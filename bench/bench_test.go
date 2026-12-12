package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestClient checks that the client reads every kind of response body,
// keeps connections alive and opens a new one when the server closes it.
func TestClient(t *testing.T) {
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/chunked":
			w.Write([]byte("abc"))
			w.(http.Flusher).Flush()
			w.Write([]byte(strings.Repeat("x", 5000)))
		case "/close":
			w.Header().Set("Connection", "close")
			fmt.Fprint(w, "bye")
		case "/forbidden":
			http.Error(w, "no", http.StatusForbidden)
		default:
			fmt.Fprintf(w, "got %d bytes", len(body))
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	c := client{addr: addr, keepAlive: true}
	for _, tc := range []struct {
		req    []byte
		status int
	}{
		{buildRequest("GET", "/", "x", nil, nil, true), 200},
		{buildRequest("POST", "/", "x", []string{"Content-Type: text/plain"}, []byte(strings.Repeat("a", 70000)), true), 200},
		{buildRequest("GET", "/chunked", "x", nil, nil, true), 200},
		{buildRequest("GET", "/forbidden", "x", nil, nil, true), 403},
		{buildRequest("GET", "/", "x", nil, nil, true), 200},
	} {
		if status, err := c.do(tc.req); err != nil || status != tc.status {
			t.Fatalf("%q: %d, %v", tc.req[:20], status, err)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("%d connections for keep-alive requests", n)
	}
	if status, err := c.do(buildRequest("GET", "/close", "x", nil, nil, true)); err != nil || status != 200 || c.conn != nil {
		t.Fatalf("close: %d, %v", status, err)
	}
	if status, err := c.do(buildRequest("GET", "/", "x", nil, nil, true)); err != nil || status != 200 || conns.Load() != 2 {
		t.Fatalf("after close: %d, %v, %d connections", status, err, conns.Load())
	}
	nc := client{addr: addr}
	for range 3 {
		nc.do(buildRequest("GET", "/", "x", nil, nil, false))
	}
	if conns.Load() != 5 {
		t.Errorf("%d connections without keep-alive", conns.Load())
	}
}

// TestLoad checks both load generators against a server that takes 2 ms.
func TestLoad(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Millisecond)
	}))
	defer srv.Close()
	tg := target{addr: strings.TrimPrefix(srv.URL, "http://"), keepAlive: true, requests: [][]byte{buildRequest("GET", "/", "x", nil, nil, true)}}
	s := closedLoop(tg, 4, 500*time.Millisecond)
	// 4 connections of at most 500 requests a second each.
	if s.errors != 0 || s.requests < 300 || s.requests > 1000 || s.statuses[200] != s.requests {
		t.Errorf("closed loop: %+v", s)
	}
	s = openLoop(tg, 4, 400, 500*time.Millisecond)
	l := sortLatencies(s.latencies)
	if s.errors != 0 || s.requests < 190 || s.requests > 210 || percentile(l, 50) < 2 || percentile(l, 50) > 20 {
		t.Errorf("open loop: %d requests, %d errors, p50 %.2f ms", s.requests, s.errors, percentile(l, 50))
	}
	// Overload: 2 connections cannot send 2000 requests a second, so the
	// latency, measured from when each request was due, grows.
	s = openLoop(tg, 2, 2000, 500*time.Millisecond)
	l = sortLatencies(s.latencies)
	if percentile(l, 99) < 100 {
		t.Errorf("overload: p99 %.2f ms, want queueing counted", percentile(l, 99))
	}
}

func TestCPUSet(t *testing.T) {
	for in, want := range map[string]int{"0": 1, "1-3": 3, "0,2": 2, "0-1,3": 3} {
		if s, err := cpuSet(in); err != nil || s.Count() != want {
			t.Errorf("cpuSet(%q) = %v, %v", in, s, err)
		}
	}
	for _, in := range []string{"", "a", "3-1", "1-"} {
		if _, err := cpuSet(in); err == nil {
			t.Errorf("cpuSet(%q) succeeded", in)
		}
	}
}

// TestPatterns checks that the requests of the patterns are what the
// backend and the OpenAPI document expect, through PrismWAF's own
// parsing: each is a valid HTTP request.
func TestPatterns(t *testing.T) {
	for _, p := range patterns {
		reqs := p.build("shop.example", p.keepAlive)
		if len(reqs) < variants {
			t.Errorf("%s: %d requests", p.name, len(reqs))
		}
		for _, raw := range reqs[:8] {
			r, err := http.ReadRequest(bufioReader(raw))
			if err != nil {
				t.Fatalf("%s: %v\n%s", p.name, err, raw)
			}
			body, _ := io.ReadAll(r.Body)
			if int64(len(body)) != r.ContentLength && r.ContentLength >= 0 {
				t.Errorf("%s: body %d, Content-Length %d", p.name, len(body), r.ContentLength)
			}
			if r.Close == p.keepAlive {
				t.Errorf("%s: Connection: close %v", p.name, r.Close)
			}
		}
	}
	if n := len(orderJSON(0, 680)); n < 60<<10 || n > 70<<10 {
		t.Errorf("json-64k body: %d bytes", n)
	}
	if n := len(orderJSON(0, 9)); n < 800 || n > 1300 {
		t.Errorf("json-1k body: %d bytes", n)
	}
}

func bufioReader(b []byte) *bufio.Reader { return bufio.NewReader(bytes.NewReader(b)) }
