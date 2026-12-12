package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestProxyForwardsRequest(t *testing.T) {
	var got struct {
		method, path, query, body, header, host, xff string
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.method = r.Method
		got.path = r.URL.Path
		got.query = r.URL.RawQuery
		got.body = string(b)
		got.header = r.Header.Get("X-Test")
		got.host = r.Host
		got.xff = r.Header.Get("X-Forwarded-For")
		w.Header().Set("X-Backend", "ok")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, "hello from backend")
	}))
	defer backend.Close()

	u, err := ParseBackend(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Config{Backends: []*url.URL{u}})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(h)
	defer front.Close()

	req, _ := http.NewRequest(http.MethodPost, front.URL+"/api/items?id=42", strings.NewReader("payload"))
	req.Header.Set("X-Test", "value")
	req.Host = "example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusCreated {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusCreated)
	}
	if string(body) != "hello from backend" {
		t.Errorf("body = %q", body)
	}
	if resp.Header.Get("X-Backend") != "ok" {
		t.Errorf("response header X-Backend not forwarded")
	}
	if got.method != http.MethodPost || got.path != "/api/items" || got.query != "id=42" {
		t.Errorf("backend saw %s %s?%s", got.method, got.path, got.query)
	}
	if got.body != "payload" {
		t.Errorf("backend body = %q", got.body)
	}
	if got.header != "value" {
		t.Errorf("backend X-Test = %q", got.header)
	}
	if got.host != "example.com" {
		t.Errorf("backend Host = %q, want example.com", got.host)
	}
	if got.xff == "" {
		t.Errorf("X-Forwarded-For not set")
	}
}

func TestProxyBackendDown(t *testing.T) {
	backend := httptest.NewServer(http.NotFoundHandler())
	u, _ := ParseBackend(backend.URL)
	backend.Close() // make the backend unreachable

	h, err := New(Config{Backends: []*url.URL{u}})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadGateway)
	}
}

func TestParseBackend(t *testing.T) {
	for _, tc := range []struct {
		in      string
		wantErr bool
	}{
		{"http://127.0.0.1:8081", false},
		{"https://backend.internal", false},
		{"127.0.0.1:8081", true},
		{"ftp://example.com", true},
		{"http://", true},
	} {
		_, err := ParseBackend(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseBackend(%q) err = %v, wantErr %v", tc.in, err, tc.wantErr)
		}
	}
}

func TestProxyHTTPSBackend(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secure "+r.URL.Path)
	}))
	defer backend.Close()
	u, _ := ParseBackend(backend.URL)

	// backend.Client() trusts the test server's self-signed certificate.
	h, err := New(Config{Backends: []*url.URL{u}, Transport: backend.Client().Transport})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "secure /x" {
		t.Errorf("got %d %q", rec.Code, rec.Body.String())
	}

	// With the default transport, the untrusted certificate is rejected.
	h, _ = New(Config{Backends: []*url.URL{u}})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != http.StatusBadGateway {
		t.Errorf("untrusted backend: status = %d, want 502", rec.Code)
	}
}

func TestProxyTLSFrontendSetsForwardedProto(t *testing.T) {
	var proto string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto = r.Header.Get("X-Forwarded-Proto")
	}))
	defer backend.Close()
	u, _ := ParseBackend(backend.URL)
	h, _ := New(Config{Backends: []*url.URL{u}})

	front := httptest.NewTLSServer(h)
	defer front.Close()
	resp, err := front.Client().Get(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if proto != "https" {
		t.Errorf("X-Forwarded-Proto = %q, want https", proto)
	}
}

// TestProxyReusesConnections checks that concurrent requests reuse the
// connections to the backend instead of opening one each.
func TestProxyReusesConnections(t *testing.T) {
	var conns atomic.Int64
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Millisecond)
	}))
	backend.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	backend.Start()
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
	p, err := New(Config{Backends: []*url.URL{u}})
	if err != nil {
		t.Fatal(err)
	}
	const concurrency, rounds = 20, 10
	for range rounds {
		var wg sync.WaitGroup
		for range concurrency {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rec := httptest.NewRecorder()
				p.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
				if rec.Code != http.StatusOK {
					t.Errorf("status %d", rec.Code)
				}
			}()
		}
		wg.Wait()
	}
	// With http.DefaultTransport, which keeps 2 idle connections, most of
	// the 200 requests open a connection.
	if n := conns.Load(); n > concurrency*2 {
		t.Errorf("%d connections to the backend for %d rounds of %d requests", n, rounds, concurrency)
	}
}
