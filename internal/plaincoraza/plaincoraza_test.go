package plaincoraza_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cmc-labo/prism-waf/internal/plaincoraza"
	"github.com/cmc-labo/prism-waf/prismwaf"
)

// TestArgumentLimit records a difference described in
// docs/coraza-comparison.md: Coraza does not inspect arguments beyond its
// limit (1000 by default), so an attack after 1000 dummy arguments passes
// its middleware, while PrismWAF rejects requests with too many arguments.
// If Coraza changes this, update the document.
func TestArgumentLimit(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })
	coraza, err := plaincoraza.Wrap(ok, plaincoraza.Config{})
	if err != nil {
		t.Fatal(err)
	}
	waf, err := prismwaf.New(prismwaf.Options{Engine: prismwaf.EngineCRS, AuditLog: io.Discard, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	payload := "comment=" + url.QueryEscape("1' UNION SELECT password FROM users--")
	send := func(h http.Handler, dummies int) int {
		srv := httptest.NewServer(h)
		defer srv.Close()
		body := strings.Repeat("f=x&", dummies) + payload
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/comments", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Accept", "*/*")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct {
		name    string
		h       http.Handler
		dummies int
		want    int
	}{
		{"coraza, payload alone", coraza, 0, http.StatusForbidden},
		{"coraza, after 1000 arguments", coraza, 1000, http.StatusOK},
		{"prismwaf, payload alone", waf.Middleware(ok), 0, http.StatusForbidden},
		{"prismwaf, after 1000 arguments", waf.Middleware(ok), 1000, http.StatusBadRequest},
	} {
		if got := send(c.h, c.dummies); got != c.want {
			t.Errorf("%s: status %d, want %d", c.name, got, c.want)
		}
	}
}
