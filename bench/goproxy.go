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
// PrismWAF's checks. With a non-nil wrap, the proxy runs behind it: the
// coraza rulesets.
func runGoProxy(addr, backend string, wrap func(http.Handler) (http.Handler, error)) error {
	u := &url.URL{Scheme: "http", Host: backend}
	rp := &httputil.ReverseProxy{
		Transport: proxy.NewTransport(),
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.SetXForwarded()
			r.Out.Host = r.In.Host
		},
	}
	var h http.Handler = rp
	if wrap != nil {
		var err error
		if h, err = wrap(rp); err != nil {
			return err
		}
	}
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	return srv.ListenAndServe()
}
