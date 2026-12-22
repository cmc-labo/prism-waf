package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// nginxImage is the official nginx image, stable branch. See
// docs/nginx-comparison.md.
const nginxImage = "nginx:1.30-alpine"

// plainNginx configures a ruleset that runs nginx alone, without any WAF
// module, instead of PrismWAF.
type plainNginx struct {
	// accessLog writes nginx's default access log ("main" format) to a
	// file, as nginx's default configuration does. PrismWAF writes no
	// line for requests that it lets pass.
	accessLog bool
	tls       bool
	// limits turns on nginx's own protections, at limits that the load
	// does not reach, so that their cost is measured: limit_req and
	// limit_conn per client address (taken from X-Forwarded-For), a body
	// size limit, and timeouts of slow clients.
	limits bool
}

// conf returns the configuration of nginx for n, which listens on
// port and proxies to backend with workers worker processes.
//
// It departs from the defaults of the image where PrismWAF would
// otherwise do something else: a pool of idle connections to the backend
// (keepalive, as PrismWAF has; nginx opens a new connection per request by
// default), and request bodies up to 128 KiB held in memory (as PrismWAF
// holds bodies up to -max-body; nginx writes bodies over 16 KiB to a
// temporary file by default).
func (n *plainNginx) conf(port, backend string, workers int, certDir string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `worker_processes %d;
error_log /tmp/error.log warn;
pid /tmp/nginx.pid;

events {
    worker_connections 4096;
}

http {
    default_type application/octet-stream;
    sendfile on;
    keepalive_timeout 65;
    keepalive_requests 100000;
    client_body_buffer_size 128k;
`, workers)
	if n.accessLog {
		b.WriteString(`    log_format main '$remote_addr - $remote_user [$time_local] "$request" '
                    '$status $body_bytes_sent "$http_referer" '
                    '"$http_user_agent" "$http_x_forwarded_for"';
    access_log /tmp/access.log main;
`)
	} else {
		b.WriteString("    access_log off;\n")
	}
	if n.limits {
		// As PrismWAF's "full" ruleset: the client address from
		// X-Forwarded-For of the load generator (500 addresses), and
		// limits far above the load, so that the counting is measured,
		// not the rejections.
		b.WriteString(`    set_real_ip_from 127.0.0.1;
    real_ip_header X-Forwarded-For;
    limit_req_zone $binary_remote_addr zone=perip:10m rate=1000000r/s;
    limit_conn_zone $binary_remote_addr zone=connperip:10m;
    limit_req zone=perip burst=1000 nodelay;
    limit_conn connperip 1000;
    client_header_timeout 10s;
    client_body_timeout 20s;
    client_max_body_size 128k;
`)
	}
	fmt.Fprintf(&b, `
    upstream bench_backend {
        server %s;
        keepalive 64;
    }

    server {
`, backend)
	if n.tls {
		fmt.Fprintf(&b, `        listen 127.0.0.1:%s ssl;
        ssl_certificate %s/cert.pem;
        ssl_certificate_key %s/key.pem;
        ssl_protocols TLSv1.3;
`, port, certDir, certDir)
	} else {
		fmt.Fprintf(&b, "        listen 127.0.0.1:%s;\n", port)
	}
	b.WriteString(`
        location / {
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_pass http://bench_backend;
        }
    }
}
`)
	return b.String()
}

// nginxArgs returns the arguments of docker that run ruleset rs, of nginx
// alone, on addr, on the CPUs of PrismWAF.
func nginxArgs(o options, e *env, rs ruleset, addr, cidfile string) ([]string, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	workers := 1
	if o.wafCPUs != "" {
		set, err := cpuSet(o.wafCPUs)
		if err != nil {
			return nil, fmt.Errorf("-waf-cpus: %w", err)
		}
		workers = set.Count()
	}
	const certDir = "/etc/bench-tls"
	conf := filepath.Join(e.dir, "nginx-"+rs.name+".conf")
	if err := os.WriteFile(conf, []byte(rs.nginx.conf(port, e.backend, workers, certDir)), 0o644); err != nil {
		return nil, err
	}
	args := []string{"run", "--rm", "--network", "host", "--cidfile", cidfile}
	if o.wafCPUs != "" {
		args = append(args, "--cpuset-cpus", o.wafCPUs)
	}
	args = append(args, "-v", conf+":/etc/nginx/nginx.conf:ro")
	if rs.nginx.tls {
		args = append(args, "-v", e.cert+":"+certDir+"/cert.pem:ro", "-v", e.key+":"+certDir+"/key.pem:ro")
	}
	// Without the image's entrypoint scripts, which only adjust the
	// default configuration.
	return append(args, "--entrypoint", "nginx", nginxImage, "-g", "daemon off;"), nil
}

// inContainer reports whether rs runs in a container rather than as a
// process of this machine.
func (rs ruleset) inContainer() bool { return rs.modsec != nil || rs.nginx != nil }

// other reports whether rs runs another WAF or proxy than PrismWAF, which
// the benchmark only runs when named.
func (rs ruleset) other() bool { return rs.inContainer() || rs.coraza > 0 }
