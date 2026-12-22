// Command bench measures the throughput and latency of PrismWAF with
// several rulesets and traffic patterns, and writes the results as JSON
// and Markdown. See docs/performance.md.
//
//	go run ./bench                                   # everything, ~25 minutes a run
//	go run ./bench -rulesets builtin,crs-pl1 -patterns get,json-1k -runs 1 -duration 5s
//	go run ./bench -rulesets go-proxy,crs-pl1,nginx,modsec-pl1   # against ModSecurity, needs Docker
//	go run ./bench -rulesets go-proxy,crs-pl1,coraza-pl1         # against Coraza's own middleware
//	go run ./bench -rulesets go-proxy,builtin,nginx-alone        # against nginx alone, needs Docker
//
// PrismWAF runs as a separate process on -waf-cpus (with GOMAXPROCS set to
// their number); the load generator and the backend run in this process on
// -bench-cpus, so that they do not take PrismWAF's CPU time.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cmc-labo/prism-waf/internal/geo/geotest"
	"github.com/cmc-labo/prism-waf/internal/plaincoraza"
)

type options struct {
	prismwaf           string
	duration, warmup   time.Duration
	conns, rateConns   int
	runs               int
	rulesets           []string
	patterns           []string
	lightRate          float64
	halfLoad           bool
	wafCPUs, benchCPUs string
	wafMemoryMax       string
	out                string
}

// env is what the rulesets need.
type env struct {
	dir            string
	backend        string
	geoDB, openAPI string
	crsExclusions  string
	cert, key      string
	prismwaf       string
}

// Result is one measurement.
type Result struct {
	Ruleset string `json:"ruleset"`
	Pattern string `json:"pattern"`
	// Load is "max" (closed loop with Conns connections), or a fixed rate:
	// "light" (LightRate per second) or "half" (half of the max
	// throughput measured just before).
	Load     string         `json:"load"`
	Rate     float64        `json:"rate,omitempty"`
	Conns    int            `json:"conns"`
	Run      int            `json:"run"`
	Requests int            `json:"requests"`
	Errors   int            `json:"errors"`
	Statuses map[string]int `json:"statuses"`
	Seconds  float64        `json:"seconds"`
	RPS      float64        `json:"rps"`
	P50      float64        `json:"p50_ms"`
	P90      float64        `json:"p90_ms"`
	P99      float64        `json:"p99_ms"`
	P999     float64        `json:"p999_ms"`
	Max      float64        `json:"max_ms"`
	// WAFCPU is the CPU time of PrismWAF in seconds, and CPUPerRequest
	// that per request in microseconds.
	WAFCPU        float64 `json:"waf_cpu_s,omitempty"`
	WAFCPUUtil    float64 `json:"waf_cpu_util,omitempty"`
	CPUPerRequest float64 `json:"waf_cpu_us_per_request,omitempty"`
	// WAFRSS is the peak resident memory of PrismWAF in MiB, since it was
	// started for the pattern.
	WAFRSS float64 `json:"waf_peak_rss_mib,omitempty"`
	// WAFExit is how PrismWAF ended during the measurement, e.g. "signal:
	// killed" when the kernel ran out of memory, or "" if it did not.
	WAFExit string `json:"waf_exit,omitempty"`
}

// Report is the output file.
type Report struct {
	Date     string    `json:"date"`
	Host     HostInfo  `json:"host"`
	Options  any       `json:"options"`
	Patterns []NameDoc `json:"patterns"`
	Rulesets []NameDoc `json:"rulesets"`
	Results  []Result  `json:"results"`
}

type HostInfo struct {
	OS, Arch, CPU, Go, Kernel string
	CPUs                      int
	MemoryMiB                 int
	WAFCPUs, BenchCPUs        string
}

type NameDoc struct {
	Name string `json:"name"`
	Desc string `json:"desc"`
}

func main() {
	var o options
	var rs, ps string
	flag.StringVar(&o.prismwaf, "prismwaf", "", "prismwaf binary (default: build ./cmd/prismwaf)")
	flag.DurationVar(&o.duration, "duration", 10*time.Second, "duration of each measurement")
	flag.DurationVar(&o.warmup, "warmup", 2*time.Second, "warm-up before each pattern")
	flag.IntVar(&o.conns, "conns", 32, "connections of the throughput measurements")
	flag.IntVar(&o.rateConns, "rate-conns", 64, "maximum connections of the fixed-rate measurements")
	flag.IntVar(&o.runs, "runs", 3, "runs of everything; the report gives the median")
	flag.StringVar(&rs, "rulesets", "", "comma-separated rulesets (default: all but those of other WAFs and proxies: coraza-*, nginx*, modsec-*)")
	flag.StringVar(&ps, "patterns", "", "comma-separated patterns (default: all)")
	flag.Float64Var(&o.lightRate, "light-rate", 200, "requests per second of the light-load latency measurements; 0 skips them")
	flag.BoolVar(&o.halfLoad, "half-load", true, "measure latency at half of the max throughput")
	flag.StringVar(&o.wafCPUs, "waf-cpus", "1", `CPUs to run PrismWAF on (taskset list); "" does not pin`)
	flag.StringVar(&o.benchCPUs, "bench-cpus", "0", `CPUs to run the load generator and backend on; "" does not pin`)
	flag.StringVar(&o.wafMemoryMax, "waf-memory-max", "", `memory limit of the WAF process, e.g. "800M", without swap, in a systemd user scope; "" for none`)
	flag.StringVar(&o.out, "out", "bench-results", "directory to write results.json and results.md to")
	list := flag.Bool("list", false, "list the rulesets and patterns and exit")
	serveProxy := flag.String("serve-proxy", "", "run the minimal reverse proxy of the go-proxy ruleset on this address (internal)")
	proxyBackend := flag.String("proxy-backend", "", "backend address of -serve-proxy (internal)")
	corazaPL := flag.Int("coraza", 0, "with -serve-proxy, inspect with Coraza's middleware and the CRS at this paranoia level (internal)")
	corazaRules := flag.String("coraza-rules", "", "with -coraza, a SecLang file to load after the CRS (internal)")
	corazaAudit := flag.String("coraza-audit-log", "", "with -coraza, the audit log file (internal)")
	flag.Parse()
	if *serveProxy != "" {
		var wrap func(http.Handler) (http.Handler, error)
		if *corazaPL > 0 {
			cfg := plaincoraza.Config{ParanoiaLevel: *corazaPL, MaxArgs: 4000, AuditLog: *corazaAudit}
			if *corazaRules != "" {
				cfg.RulesAfter = []string{*corazaRules}
			}
			wrap = func(h http.Handler) (http.Handler, error) { return plaincoraza.Wrap(h, cfg) }
		}
		log.Fatal(runGoProxy(*serveProxy, *proxyBackend, wrap))
	}
	if *list {
		for _, r := range rulesets {
			fmt.Printf("ruleset %-12s %s\n", r.name, r.desc)
		}
		for _, p := range patterns {
			fmt.Printf("pattern %-12s %s\n", p.name, p.desc)
		}
		return
	}
	o.rulesets, o.patterns = splitList(rs), splitList(ps)
	if err := run(o); err != nil {
		log.Fatal(err)
	}
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func run(o options) error {
	for _, name := range o.rulesets {
		if !slices.ContainsFunc(rulesets, func(r ruleset) bool { return r.name == name }) {
			return fmt.Errorf("unknown ruleset %q (see -list)", name)
		}
	}
	for _, name := range o.patterns {
		if !slices.ContainsFunc(patterns, func(p pattern) bool { return p.name == name }) {
			return fmt.Errorf("unknown pattern %q (see -list)", name)
		}
	}
	if o.benchCPUs != "" {
		set, err := cpuSet(o.benchCPUs)
		if err != nil {
			return fmt.Errorf("-bench-cpus: %w", err)
		}
		// All threads of this process, including those started later.
		runtime.LockOSThread()
		if err := unix.SchedSetaffinity(0, set); err != nil {
			return fmt.Errorf("-bench-cpus: %w", err)
		}
		runtime.UnlockOSThread()
		for _, tid := range threads() {
			unix.SchedSetaffinity(tid, set)
		}
		runtime.GOMAXPROCS(set.Count())
	}
	dir, err := os.MkdirTemp("", "prismwaf-bench")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	e, err := setup(o, dir)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	go (&http.Server{Handler: backend(), ReadHeaderTimeout: 10 * time.Second}).Serve(ln)
	e.backend = ln.Addr().String()

	rep := Report{Date: time.Now().UTC().Format(time.RFC3339), Host: hostInfo(o), Options: map[string]any{
		"duration": o.duration.String(), "warmup": o.warmup.String(), "conns": o.conns, "rate_conns": o.rateConns,
		"runs": o.runs, "light_rate": o.lightRate, "half_load": o.halfLoad, "waf_memory_max": o.wafMemoryMax,
	}}
	for _, p := range patterns {
		rep.Patterns = append(rep.Patterns, NameDoc{p.name, p.desc})
	}
	for _, r := range rulesets {
		rep.Rulesets = append(rep.Rulesets, NameDoc{r.name, r.desc})
	}
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		return err
	}
	for run := 1; run <= o.runs; run++ {
		for _, rs := range rulesets {
			if len(o.rulesets) > 0 && !slices.Contains(o.rulesets, rs.name) {
				continue
			}
			// The rulesets of other WAFs, for comparison: only when named.
			if len(o.rulesets) == 0 && rs.other() {
				continue
			}
			res, err := runRuleset(o, e, rs, run)
			if err != nil {
				return fmt.Errorf("%s: %w", rs.name, err)
			}
			rep.Results = append(rep.Results, res...)
			// Save as we go: a full run takes long.
			if err := write(o.out, rep); err != nil {
				return err
			}
		}
	}
	log.Printf("results in %s", o.out)
	return nil
}

func setup(o options, dir string) (*env, error) {
	e := &env{dir: dir, prismwaf: o.prismwaf}
	if e.prismwaf == "" {
		e.prismwaf = filepath.Join(dir, "prismwaf")
		log.Printf("building prismwaf")
		cmd := exec.Command("go", "build", "-o", e.prismwaf, "./cmd/prismwaf")
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("building prismwaf (run from the repository root, or set -prismwaf): %w", err)
		}
	}
	e.geoDB = filepath.Join(dir, "country.mmdb")
	if err := (geotest.DB{Networks: map[string]any{"8.8.8.0/24": "US", "198.51.100.0/24": "US", "203.0.113.0/24": "JP"}}).Write(e.geoDB); err != nil {
		return nil, err
	}
	e.openAPI = filepath.Join(dir, "openapi.yaml")
	if err := os.WriteFile(e.openAPI, []byte(openAPIDoc), 0o644); err != nil {
		return nil, err
	}
	e.crsExclusions = filepath.Join(dir, "crs-exclusions.conf")
	if err := os.WriteFile(e.crsExclusions, []byte(crsExclusions), 0o644); err != nil {
		return nil, err
	}
	e.cert, e.key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	return e, selfSigned(e.cert, e.key)
}

// backend answers like a small application: a page of 2 KB, or JSON of
// 300 bytes under /api/, after reading the body.
func backend() http.Handler {
	page := bytes.Repeat([]byte("<p>PrismWAF benchmark page.</p>\n"), 64)
	data := []byte(`{"ok":true,"items":[{"sku":"SKU-000001","name":"Trail running shoes","price":12800},{"sku":"SKU-000002","name":"Rain jacket","price":15800}],"page":1,"total":2,"next":null,"took_ms":3,"request_id":"b7f3c1a2"}`)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		body, ctype := page, "text/html; charset=utf-8"
		if strings.HasPrefix(r.URL.Path, "/api/") {
			body, ctype = data, "application/json"
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Write(body)
	})
}

type wafProcess struct {
	cmd  *exec.Cmd
	addr string
	log  *os.File
	// container is set for the modsec and nginx rulesets, whose processes run in a
	// container rather than as cmd.
	container *container
	// exited is closed when the process has ended; err is then how.
	exited chan struct{}
	err    error
}

// exit returns how the process ended, or "" if it is running.
func (w *wafProcess) exit() string {
	select {
	case <-w.exited:
		if w.err == nil {
			return "exit status 0"
		}
		return w.err.Error()
	default:
		return ""
	}
}

func startWAF(o options, e *env, rs ruleset) (*wafProcess, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	addr := ln.Addr().String()
	ln.Close()
	audit := filepath.Join(e.dir, "audit-"+rs.name+".jsonl")
	os.Remove(audit)
	cidfile := filepath.Join(e.dir, "cid-"+rs.name)
	os.Remove(cidfile)
	name, args := e.prismwaf, []string{"-listen", addr, "-backend", "http://" + e.backend, "-audit-log", audit}
	switch {
	case rs.modsec != nil:
		// docker pins the container to -waf-cpus itself.
		name = "docker"
		if args, err = containerArgs(o, e, rs, addr, cidfile); err != nil {
			return nil, err
		}
	case rs.nginx != nil:
		name = "docker"
		if args, err = nginxArgs(o, e, rs, addr, cidfile); err != nil {
			return nil, err
		}
	case rs.goProxy || rs.coraza > 0:
		if name, err = os.Executable(); err != nil {
			return nil, err
		}
		args = []string{"-serve-proxy", addr, "-proxy-backend", e.backend}
		if rs.coraza > 0 {
			args = append(args, "-coraza", strconv.Itoa(rs.coraza), "-coraza-audit-log", audit)
			if rs.exclusions {
				args = append(args, "-coraza-rules", e.crsExclusions)
			}
		}
	default:
		args = append(args, rs.args(e)...)
	}
	if o.wafCPUs != "" && !rs.inContainer() {
		args = append([]string{"-c", o.wafCPUs, name}, args...)
		name = "taskset"
	}
	if o.wafMemoryMax != "" && !rs.inContainer() {
		// The scope runs the command in this process, so its PID is the
		// WAF's; the kernel kills it at the limit.
		args = append([]string{"--user", "--scope", "-q", "-p", "MemoryMax=" + o.wafMemoryMax, "-p", "MemorySwapMax=0", name}, args...)
		name = "systemd-run"
	}
	logf, err := os.Create(filepath.Join(e.dir, "prismwaf-"+rs.name+".log"))
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.Env = os.Environ()
	if o.wafCPUs != "" {
		set, err := cpuSet(o.wafCPUs)
		if err != nil {
			return nil, fmt.Errorf("-waf-cpus: %w", err)
		}
		cmd.Env = append(cmd.Env, "GOMAXPROCS="+strconv.Itoa(set.Count()))
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	w := &wafProcess{cmd: cmd, addr: addr, log: logf, exited: make(chan struct{})}
	go func() { w.err = cmd.Wait(); close(w.exited) }()
	t := target{addr: addr, keepAlive: true, requests: [][]byte{buildRequest("GET", "/", "bench", browserHeaders(0, acceptHTML), nil, true)}}
	if rs.tls {
		t.tls = &tls.Config{InsecureSkipVerify: true}
	}
	c := client{addr: t.addr, tls: t.tls}
	for deadline := time.Now().Add(60 * time.Second); ; {
		if status, err := c.do(t.requests[0]); err == nil && status == 200 {
			c.close()
			if rs.inContainer() {
				if w.container, err = findContainer(cidfile); err != nil {
					w.stop()
					return nil, err
				}
			}
			return w, nil
		}
		if time.Now().After(deadline) || w.exit() != "" {
			w.stop()
			out, _ := os.ReadFile(logf.Name())
			return nil, fmt.Errorf("%s did not start:\n%s", rs.name, out)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (w *wafProcess) stop() {
	// docker passes the signal on to the container.
	w.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-w.exited:
	case <-time.After(15 * time.Second):
		w.cmd.Process.Kill()
		<-w.exited
	}
	if w.container != nil {
		close(w.container.done)
	}
	w.log.Close()
}

// cpu returns the CPU time of the WAF in seconds.
func (w *wafProcess) cpu() float64 {
	if w.container != nil {
		return w.container.cpu()
	}
	return procCPU(w.cmd.Process.Pid)
}

// rss returns the peak memory of the WAF in MiB since it started.
func (w *wafProcess) rss() float64 {
	if w.container != nil {
		return w.container.rss()
	}
	return procRSS(w.cmd.Process.Pid)
}

// runRuleset measures the patterns with a ruleset. PrismWAF is started
// afresh for each pattern, so that its peak memory is that of the pattern
// and a crash spoils only the measurement during which it happened.
func runRuleset(o options, e *env, rs ruleset, run int) ([]Result, error) {
	var results []Result
	for _, p := range patterns {
		if len(o.patterns) > 0 && !slices.Contains(o.patterns, p.name) || len(rs.patterns) > 0 && !slices.Contains(rs.patterns, p.name) {
			continue
		}
		rp, err := runPattern(o, e, rs, p, run)
		if err != nil {
			return nil, err
		}
		results = append(results, rp...)
	}
	return results, nil
}

func runPattern(o options, e *env, rs ruleset, p pattern, run int) ([]Result, error) {
	addr := e.backend
	var waf *wafProcess
	if !rs.direct {
		var err error
		if waf, err = startWAF(o, e, rs); err != nil {
			return nil, err
		}
		defer waf.stop()
		addr = waf.addr
	}
	var results []Result
	{
		t := target{addr: addr, keepAlive: p.keepAlive, requests: p.build("shop.example", p.keepAlive)}
		if rs.tls {
			// No session resumption: a new connection costs a full
			// handshake, as for a new visitor.
			t.tls = &tls.Config{InsecureSkipVerify: true}
		}
		closedLoop(t, o.conns, o.warmup)
		measure := func(load string, rate float64, f func() sample) Result {
			var cpu0 float64
			if waf != nil {
				cpu0 = waf.cpu()
			}
			s := f()
			r := result(rs.name, p.name, load, rate, run, s)
			if waf != nil {
				r.WAFExit = waf.exit()
				r.WAFRSS = waf.rss()
			}
			if waf != nil && r.WAFExit == "" {
				r.WAFCPU = waf.cpu() - cpu0
				r.WAFCPUUtil = r.WAFCPU / s.elapsed.Seconds()
				if s.requests > 0 {
					r.CPUPerRequest = r.WAFCPU * 1e6 / float64(s.requests)
				}
			}
			log.Printf("run %d %-11s %-11s %-5s %8.0f req/s  p50 %7.2f ms  p99 %7.2f ms  errors %d  statuses %v  cpu %.0f µs/req  rss %.0f MiB%s",
				run, rs.name, p.name, load, r.RPS, r.P50, r.P99, r.Errors, r.Statuses, r.CPUPerRequest, r.WAFRSS, exitNote(r.WAFExit))
			return r
		}
		peak := measure("max", 0, func() sample { return closedLoop(t, o.conns, o.duration) })
		peak.Conns = o.conns
		results = append(results, peak)
		if p.latency && peak.WAFExit == "" {
			// A light load must be light: under half of the max throughput.
			if o.lightRate > 0 && o.lightRate <= peak.RPS/2 {
				r := measure("light", o.lightRate, func() sample { return openLoop(t, o.rateConns, o.lightRate, o.duration) })
				r.Conns = o.rateConns
				results = append(results, r)
			}
			if o.halfLoad && peak.RPS > 0 {
				rate := peak.RPS / 2
				r := measure("half", rate, func() sample { return openLoop(t, o.rateConns, rate, o.duration) })
				r.Conns = o.rateConns
				results = append(results, r)
			}
		}
	}
	if waf != nil {
		// Each result has the peak so far; the pattern's is the last.
		rss := results[len(results)-1].WAFRSS
		for i := range results {
			results[i].WAFRSS = max(results[i].WAFRSS, rss)
		}
	}
	return results, nil
}

func exitNote(exit string) string {
	if exit == "" {
		return ""
	}
	return "  WAF ENDED: " + exit
}

func result(rs, p, load string, rate float64, run int, s sample) Result {
	l := sortLatencies(s.latencies)
	r := Result{Ruleset: rs, Pattern: p, Load: load, Rate: rate, Run: run, Requests: s.requests, Errors: s.errors,
		Statuses: map[string]int{}, Seconds: s.elapsed.Seconds(), RPS: float64(s.requests) / s.elapsed.Seconds(),
		P50: percentile(l, 50), P90: percentile(l, 90), P99: percentile(l, 99), P999: percentile(l, 99.9), Max: percentile(l, 100)}
	for k, v := range s.statuses {
		r.Statuses[strconv.Itoa(k)] = v
	}
	return r
}

// procCPU returns the user and system CPU time of a process in seconds.
func procCPU(pid int) float64 {
	if pid == 0 {
		return 0
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// The fields after the command, which is in parentheses.
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+2:]))
	utime, _ := strconv.ParseFloat(f[11], 64)
	stime, _ := strconv.ParseFloat(f[12], 64)
	return (utime + stime) / 100 // USER_HZ
}

// procRSS returns the peak resident memory of a process in MiB.
func procRSS(pid int) float64 {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "VmHWM:"); ok {
			kb, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 64)
			return kb / 1024
		}
	}
	return 0
}

func threads() []int {
	entries, _ := os.ReadDir("/proc/self/task")
	var tids []int
	for _, e := range entries {
		if id, err := strconv.Atoi(e.Name()); err == nil {
			tids = append(tids, id)
		}
	}
	return tids
}

// cpuSet parses a taskset list such as "0", "1-3" or "0,2".
func cpuSet(s string) (*unix.CPUSet, error) {
	set := new(unix.CPUSet)
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return nil, errors.New("invalid CPU range " + part)
			}
		}
		for c := a; c <= b; c++ {
			set.Set(c)
		}
	}
	return set, nil
}

func hostInfo(o options) HostInfo {
	h := HostInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, Go: runtime.Version(), CPUs: runtime.NumCPU(), WAFCPUs: o.wafCPUs, BenchCPUs: o.benchCPUs}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			k, v, _ := strings.Cut(line, ":")
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			// Virtual machines may report a part number of 0.
			if (k == "model name" || k == "CPU part" || k == "Model") && h.CPU == "" && strings.Trim(v, "0x") != "" {
				h.CPU = v
			}
		}
	}
	if h.CPU == "" {
		h.CPU = "model not reported"
	}
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		h.Kernel = unix.ByteSliceToString(u.Release[:])
	}
	var si unix.Sysinfo_t
	if unix.Sysinfo(&si) == nil {
		h.MemoryMiB = int(uint64(si.Totalram) * uint64(si.Unit) >> 20)
	}
	return h
}

func selfSigned(certFile, keyFile string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
}

func write(dir string, rep Report) error {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "results.json"), b, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "results.md"), []byte(markdown(rep)), 0o644)
}
