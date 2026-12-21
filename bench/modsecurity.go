package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// modsecImage is ModSecurity v3 in nginx with the OWASP CRS, pinned to CRS
// 4.25, the release line of the CRS that PrismWAF embeds. See
// docs/modsecurity-comparison.md.
const modsecImage = "owasp/modsecurity-crs:4.25.2-nginx-202612200312-lts"

// modsec configures a ruleset that runs modsecImage instead of PrismWAF.
type modsec struct {
	// engine is ModSecurity's SecRuleEngine: "on", or "off" for nginx
	// alone.
	engine    string
	paranoia  int
	exclusion bool // load crsExclusions, as crs-pl2 does
}

// The image proxies with a new connection to the backend for each request
// (proxy_pass to a URL, "Connection: close"). The benchmark gives nginx a
// pool of idle connections, as PrismWAF has, so that the difference is
// the inspection rather than the connection handling.
const (
	nginxUpstream = `upstream bench_backend {
    server %s;
    keepalive 64;
}
`
	nginxProxy = `proxy_set_header Host $host;
proxy_set_header X-REAL-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header Connection "";
proxy_http_version 1.1;
proxy_buffering off;
proxy_pass http://bench_backend;
`
)

// containerArgs returns the arguments of docker that run ruleset rs on addr,
// on the CPUs of PrismWAF.
func containerArgs(o options, e *env, rs ruleset, addr, cidfile string) ([]string, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	upstream := filepath.Join(e.dir, "nginx-upstream.conf.template")
	proxy := filepath.Join(e.dir, "nginx-proxy.conf.template")
	if err := os.WriteFile(upstream, []byte(fmt.Sprintf(nginxUpstream, e.backend)), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(proxy, []byte(nginxProxy), 0o644); err != nil {
		return nil, err
	}
	m := rs.modsec
	args := []string{"run", "--rm", "--network", "host", "--cidfile", cidfile}
	if o.wafCPUs != "" {
		args = append(args, "--cpuset-cpus", o.wafCPUs)
	}
	workers := "1"
	if o.wafCPUs != "" {
		set, err := cpuSet(o.wafCPUs)
		if err != nil {
			return nil, fmt.Errorf("-waf-cpus: %w", err)
		}
		workers = strconv.Itoa(set.Count())
	}
	for _, kv := range []string{
		"PORT=" + port,
		"BACKEND=http://" + e.backend,
		"NGINX_WORKER_PROCESSES=" + workers,
		"MODSEC_RULE_ENGINE=" + m.engine,
		"BLOCKING_PARANOIA=" + strconv.Itoa(max(m.paranoia, 1)),
		"ANOMALY_INBOUND=5",
		// As PrismWAF: inspect requests, not response bodies, and allow
		// the 3,400 values of json-64k.
		"MODSEC_RESP_BODY_ACCESS=off",
		"MODSEC_ARGUMENTS_LIMIT=4000",
		// Logs to files in the container, so that writing them is part
		// of its CPU time; PrismWAF writes its audit log to a file too.
		"ACCESSLOG=/tmp/access.log",
		"ERRORLOG=/tmp/error.log",
		"MODSEC_AUDIT_LOG=/tmp/audit.log",
	} {
		args = append(args, "-e", kv)
	}
	args = append(args,
		"-v", upstream+":/etc/nginx/templates/conf.d/bench-upstream.conf.template:ro",
		"-v", proxy+":/etc/nginx/templates/includes/proxy_backend.conf.template:ro")
	if m.exclusion {
		// rules/*.conf are loaded in order: after REQUEST-942.
		args = append(args, "-v", e.crsExclusions+":/etc/modsecurity.d/owasp-crs/rules/ZZ-BENCH-EXCLUSIONS.conf:ro")
	}
	return append(args, modsecImage), nil
}

// container is a running container of a modsec ruleset.
type container struct {
	cgroup string // its directory in /sys/fs/cgroup
	peak   atomic.Int64
	done   chan struct{}
}

// findContainer returns the container whose ID docker wrote to cidfile, and
// starts sampling its memory.
func findContainer(cidfile string) (*container, error) {
	b, err := os.ReadFile(cidfile)
	if err != nil {
		return nil, err
	}
	id := strings.TrimSpace(string(b))
	out, err := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", id).Output()
	if err != nil {
		return nil, fmt.Errorf("docker inspect %s: %w", id, err)
	}
	cg, err := os.ReadFile("/proc/" + strings.TrimSpace(string(out)) + "/cgroup")
	if err != nil {
		return nil, err
	}
	// cgroup v2: "0::/system.slice/docker-<id>.scope".
	_, path, ok := strings.Cut(strings.TrimSpace(string(cg)), "::")
	if !ok {
		return nil, fmt.Errorf("container %s: cgroup v2 required, got %q", id, cg)
	}
	c := &container{cgroup: filepath.Join("/sys/fs/cgroup", path), done: make(chan struct{})}
	go c.sample()
	return c, nil
}

// cpu returns the CPU time of the container's processes in seconds.
func (c *container) cpu() float64 {
	f, err := os.Open(filepath.Join(c.cgroup, "cpu.stat"))
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "usage_usec "); ok {
			us, _ := strconv.ParseFloat(v, 64)
			return us / 1e6
		}
	}
	return 0
}

// mem returns the memory of the container's processes in MiB: anonymous
// memory (heaps) and mapped files (binaries, libraries), each page counted
// once, as the cgroup accounts it. The page cache of files read and
// written, such as logs, does not count, as it does not in a process's RSS.
func (c *container) mem() float64 {
	f, err := os.Open(filepath.Join(c.cgroup, "memory.stat"))
	if err != nil {
		return 0
	}
	defer f.Close()
	var bytes float64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		if k == "anon" || k == "file_mapped" {
			n, _ := strconv.ParseFloat(v, 64)
			bytes += n
		}
	}
	return bytes / (1 << 20)
}

// sample records the peak of mem every 100 ms: Linux before 5.19 keeps no
// peak of a cgroup's memory.
func (c *container) sample() {
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		if v := int64(c.mem() * 1024); v > c.peak.Load() {
			c.peak.Store(v)
		}
		select {
		case <-c.done:
			return
		case <-t.C:
		}
	}
}

// rss returns the peak memory in MiB since the container started.
func (c *container) rss() float64 {
	if v := int64(c.mem() * 1024); v > c.peak.Load() {
		c.peak.Store(v)
	}
	return float64(c.peak.Load()) / 1024
}
