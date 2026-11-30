package waf

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cmc-labo/prism-waf/internal/audit"
	"github.com/cmc-labo/prism-waf/internal/geo"
)

// BenchmarkMiddlewareGeo measures what geo filtering adds to a typical
// request that passes the signatures. See internal/geo for the lookup
// itself.
func BenchmarkMiddlewareGeo(b *testing.B) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	for _, bc := range []struct {
		name   string
		geo    *geo.Filter
		client string
	}{
		{"without geo", nil, "203.0.113.1"},
		{"lookup only", geoFilter(b, geo.Config{}), "203.0.113.1"},
		{"allowed", geoFilter(b, geo.Config{Allow: []string{"JP"}}), "203.0.113.1"},
		{"private address", geoFilter(b, geo.Config{Allow: []string{"JP"}}), "10.1.2.3"},
		{"blocked", geoFilter(b, geo.Config{Allow: []string{"JP"}}), "198.51.100.1"},
	} {
		b.Run(bc.name, func(b *testing.B) {
			h := Middleware(next, Config{
				Inspector: mustInspector(b, 0),
				Geo:       bc.geo,
				Audit:     audit.New(io.Discard),
			})
			b.ReportAllocs()
			for b.Loop() {
				r := httptest.NewRequest("GET", "/products?category=books&sort=price&page=2", nil)
				r.RemoteAddr = bc.client + ":40000"
				r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")
				h.ServeHTTP(httptest.NewRecorder(), r)
			}
		})
	}
}
