package main

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/cmc-labo/prism-waf/internal/proxy"
)

// runGoProxy runs the go-proxy ruleset: a reverse proxy with the same
// server settings and transport as PrismWAF, without inspection, audit log
// or any other protection. The difference to PrismWAF is the cost of
// PrismWAF's checks.
func runGoProxy(addr, backend string) error {
	u := &url.URL{Scheme: "http", Host: backend}
	rp := &httputil.ReverseProxy{
		Transport: proxy.NewTransport(),
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.SetXForwarded()
			r.Out.Host = r.In.Host
		},
	}
	srv := &http.Server{Addr: addr, Handler: rp, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	return srv.ListenAndServe()
}
