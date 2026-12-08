package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cmc-labo/prism-waf/internal/geo/geotest"
)

var browser = map[string]string{
	"User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Accept":          "text/html,application/xhtml+xml,*/*;q=0.8",
	"Accept-Language": "ja,en-US;q=0.9",
	"Accept-Encoding": "gzip, deflate, br",
}

func setup(t *testing.T, env map[string]string) http.Handler {
	t.Helper()
	dir := t.TempDir()
	db := filepath.Join(dir, "country.mmdb")
	if err := (geotest.DB{Networks: map[string]any{"8.8.8.0/24": "US", "198.51.100.0/24": "US", "203.0.113.0/24": "JP"}}).Write(db); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "bot.key")
	os.WriteFile(key, []byte(strings.Repeat("k", 32)+"\n"), 0o600)
	full := map[string]string{"GEOIP_DB": db, "BOT_SECRET_FILE": key}
	for k, v := range env {
		full[k] = v
	}
	h, err := newHandler(func(k string) string { return full[k] }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, method, path, addr string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = addr
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	r.Header.Set("X-Prismwaf-Country", "JP") // forged: removed
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestExample(t *testing.T) {
	h := setup(t, map[string]string{"GEO_BLOCK": "US"})
	tests := []struct {
		name, method, path, addr string
		headers                  map[string]string
		code                     int
		body                     string
	}{
		{"browser from Japan", "GET", "/", "203.0.113.1:1", browser, 200, `こんにちは! country="JP" score=0 category=browser`},
		{"blocked country", "GET", "/", "198.51.100.1:1", browser, 403, "Forbidden"},
		{"curl is challenged", "GET", "/", "203.0.113.2:1", map[string]string{"User-Agent": "curl/8.5.0"}, 403, "<html"},
		{"the API is not challenged", "GET", "/api/status", "203.0.113.2:1", map[string]string{"User-Agent": "curl/8.5.0"}, 200, `"bot_category":"automation"`},
		{"AI crawler", "GET", "/", "203.0.113.3:1", map[string]string{"User-Agent": "GPTBot/1.2"}, 403, "Forbidden"},
		{"AI crawler on an exempt path", "GET", "/api/status", "203.0.113.3:1", map[string]string{"User-Agent": "GPTBot/1.2"}, 200, `"bot_category":"ai_crawler"`},
		{"browser signs up", "POST", "/signup", "203.0.113.4:1", browser, 200, "Welcome"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := do(h, tt.method, tt.path, tt.addr, tt.headers)
			if rec.Code != tt.code || !strings.Contains(rec.Body.String(), tt.body) {
				t.Errorf("got %d %q, want %d with %q", rec.Code, rec.Body, tt.code, tt.body)
			}
		})
	}
}

// TestExampleDetect checks that in detection mode, nobody is blocked, and
// the handlers use the score.
func TestExampleDetect(t *testing.T) {
	h := setup(t, map[string]string{"GEO_BLOCK": "US", "WAF_MODE": "detect"})
	if rec := do(h, "GET", "/", "198.51.100.1:1", browser); rec.Code != 200 || !strings.Contains(rec.Body.String(), `country="US"`) {
		t.Errorf("blocked country: %d %q", rec.Code, rec.Body)
	}
	if rec := do(h, "POST", "/signup", "203.0.113.2:1", map[string]string{"User-Agent": "curl/8.5.0"}); rec.Code != http.StatusAccepted {
		t.Errorf("curl signs up: %d %q", rec.Code, rec.Body)
	}
}

func TestExampleErrors(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"allow without database": {"GEO_ALLOW": "JP"},
		"missing key file":       {"BOT_SECRET_FILE": filepath.Join(t.TempDir(), "missing")},
		"invalid mode":           {"WAF_MODE": "strict"},
		"short key":              {"BOT_SECRET_FILE": ""},
	} {
		if name == "short key" {
			f := filepath.Join(t.TempDir(), "short.key")
			os.WriteFile(f, []byte("short"), 0o600)
			env["BOT_SECRET_FILE"] = f
		}
		if _, err := newHandler(func(k string) string { return env[k] }, io.Discard); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
