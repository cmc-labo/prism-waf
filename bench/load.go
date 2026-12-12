package main

import (
	"crypto/tls"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// target is where and how the load is sent.
type target struct {
	addr      string
	tls       *tls.Config
	keepAlive bool
	// requests are sent in turn, each worker starting at its own offset.
	requests [][]byte
}

// sample is the outcome of a load test.
type sample struct {
	requests int
	errors   int
	statuses map[int]int
	elapsed  time.Duration
	// latencies in microseconds, unsorted.
	latencies []uint32
}

type worker struct {
	c         client
	latencies []uint32
	statuses  map[int]int
	errors    int
}

func newWorkers(t target, n int) []*worker {
	ws := make([]*worker, n)
	for i := range ws {
		ws[i] = &worker{c: client{addr: t.addr, tls: t.tls, keepAlive: t.keepAlive}, statuses: map[int]int{},
			latencies: make([]uint32, 0, 1<<16)}
	}
	return ws
}

func (w *worker) record(status int, err error, d time.Duration) {
	if err != nil {
		w.errors++
		return
	}
	w.statuses[status]++
	w.latencies = append(w.latencies, uint32(min(d.Microseconds(), 1<<32-1)))
}

func merge(ws []*worker, elapsed time.Duration) sample {
	s := sample{statuses: map[int]int{}, elapsed: elapsed}
	for _, w := range ws {
		s.errors += w.errors
		for k, v := range w.statuses {
			s.statuses[k] += v
			s.requests += v
		}
		s.latencies = append(s.latencies, w.latencies...)
		w.c.close()
	}
	return s
}

// closedLoop sends requests on conns connections, each sending the next
// request when it has the response, for d: it finds the highest
// throughput. Latencies include the queueing at saturation.
func closedLoop(t target, conns int, d time.Duration) sample {
	ws := newWorkers(t, conns)
	var wg sync.WaitGroup
	start := time.Now()
	deadline := start.Add(d)
	for i, w := range ws {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := i * 7919; ; k++ {
				t0 := time.Now()
				if !t0.Before(deadline) {
					return
				}
				status, err := w.c.do(t.requests[k%len(t.requests)])
				w.record(status, err, time.Since(t0))
			}
		}()
	}
	wg.Wait()
	return merge(ws, time.Since(start))
}

// openLoop sends rate requests per second for d, whatever the responses,
// from up to conns connections. The latency of a request is measured from
// when it was due, not from when a connection was free to send it, so
// that a stall counts for every request it delays (no coordinated
// omission).
func openLoop(t target, conns int, rate float64, d time.Duration) sample {
	ws := newWorkers(t, conns)
	due := make(chan time.Time, conns*1024)
	var dropped atomic.Int64
	var wg sync.WaitGroup
	for i, w := range ws {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k := i * 7919
			for at := range due {
				status, err := w.c.do(t.requests[k%len(t.requests)])
				k++
				w.record(status, err, time.Since(at))
			}
		}()
	}
	start := time.Now()
	interval := time.Duration(float64(time.Second) / rate)
	n := int(rate * d.Seconds())
	for i := range n {
		at := start.Add(time.Duration(i) * interval)
		if wait := time.Until(at); wait > 0 {
			time.Sleep(wait)
		}
		select {
		case due <- at:
		default:
			// More than conns*1024 requests late: the target cannot keep
			// up. Count them as errors rather than queue for ever.
			dropped.Add(1)
		}
	}
	close(due)
	wg.Wait()
	s := merge(ws, time.Since(start))
	s.errors += int(dropped.Load())
	return s
}

// percentile returns the p-th percentile (0-100) of sorted latencies, in
// milliseconds.
func percentile(sorted []uint32, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(float64(len(sorted)-1) * p / 100)
	return float64(sorted[i]) / 1000
}

func sortLatencies(l []uint32) []uint32 {
	slices.Sort(l)
	return l
}
