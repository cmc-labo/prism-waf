package cache

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// origin answers with its headers and body, plus the number of the
// request, or with its status if that is an error. It answers 304 when
// If-None-Match has its ETag.
type origin struct {
	mu     sync.Mutex
	header http.Header
	body   string
	status int
	calls  int
	inm    string        // If-None-Match of the last request
	block  chan struct{} // if set, holds the responses until closed
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.calls++
	n, status, body, block := o.calls, o.status, o.body, o.block
	o.inm = r.Header.Get("If-None-Match")
	for k, v := range o.header {
		w.Header()[k] = v
	}
	etag := o.header.Get("ETag")
	o.mu.Unlock()
	if block != nil {
		<-block
	}
	if status >= 500 {
		http.Error(w, "backend down", status)
		return
	}
	if etag != "" && r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	fmt.Fprintf(w, "%s #%d", body, n)
}

func (o *origin) set(f func(o *origin)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	f(o)
}

func (o *origin) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls
}

func newOriginCache(t *testing.T, cfg Config, o *origin) *testCache {
	t.Helper()
	cfg.Logger = slog.New(slog.DiscardHandler)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	if o.body == "" {
		o.body = "hello"
	}
	return &testCache{Cache: c, handler: c.Handler(o), now: &now}
}

// idle waits until no response is being fetched, e.g. in the background.
func (tc *testCache) idle(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		tc.mu.Lock()
		n := len(tc.inflight)
		tc.mu.Unlock()
		if n == 0 {
			return
		}
	}
	t.Fatal("still fetching")
}

func TestRevalidate(t *testing.T) {
	o := &origin{header: http.Header{"Cache-Control": {"max-age=60"}, "Etag": {`"v1"`}}}
	tc := newOriginCache(t, Config{}, o)
	check(t, tc.get("/a"), 200, "MISS", "hello #1")

	// Expired: the backend confirms it with 304, and it is fresh again.
	*tc.now = tc.now.Add(61 * time.Second)
	rec := tc.get("/a")
	check(t, rec, 200, "REVALIDATED", "hello #1")
	if o.inm != `"v1"` || rec.Header().Get("Age") != "0" || rec.Header().Get("ETag") != `"v1"` {
		t.Errorf("backend got If-None-Match %q; client got %v", o.inm, rec.Header())
	}
	check(t, tc.get("/a"), 200, "HIT", "hello #1")

	// The client's own conditions are evaluated against it.
	*tc.now = tc.now.Add(61 * time.Second)
	check(t, tc.get("/a", "If-None-Match", `"v1"`), 304, "REVALIDATED", "")

	// Changed at the backend: the new response.
	o.set(func(o *origin) { o.header.Set("ETag", `"v2"`) })
	*tc.now = tc.now.Add(61 * time.Second)
	check(t, tc.get("/a"), 200, "MISS", "hello #4")
	check(t, tc.get("/a"), 200, "HIT", "hello #4")
	if s := tc.Stats(); s.Revalidated != 2 || s.Entries != 1 {
		t.Errorf("stats %+v", s)
	}

	// Now no-store: the 304 confirms the body once, which is removed.
	o.set(func(o *origin) { o.header.Set("Cache-Control", "no-store"); o.header.Set("ETag", `"v2"`) })
	*tc.now = tc.now.Add(61 * time.Second)
	check(t, tc.get("/a"), 200, "REVALIDATED", "hello #4")
	if s := tc.Stats(); s.Entries != 0 {
		t.Errorf("stats %+v", s)
	}

	// Replaced by a response that is not stored: the expired one is
	// removed, not revalidated again.
	o.set(func(o *origin) { o.header.Set("Cache-Control", "max-age=60") })
	tc.get("/a")
	o.set(func(o *origin) { o.header.Set("Cache-Control", "no-store"); o.header.Set("ETag", `"v3"`) })
	*tc.now = tc.now.Add(61 * time.Second)
	check(t, tc.get("/a"), 200, "MISS", "hello #7")
	if s := tc.Stats(); s.Entries != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestStaleWhileRevalidate(t *testing.T) {
	for _, tc := range []struct {
		name, cc string
		cfg      Config
	}{
		{"directive", "max-age=60, stale-while-revalidate=30", Config{}},
		{"default", "max-age=60", Config{StaleWhileRevalidate: 30 * time.Second}},
		{"directive over default", "max-age=60, stale-while-revalidate=30", Config{StaleWhileRevalidate: time.Hour}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &origin{header: http.Header{"Cache-Control": {tc.cc}}}
			c := newOriginCache(t, tc.cfg, o)
			check(t, c.get("/a"), 200, "MISS", "hello #1")
			*c.now = c.now.Add(70 * time.Second)
			rec := c.get("/a")
			check(t, rec, 200, "STALE", "hello #1")
			if rec.Header().Get("Age") != "70" {
				t.Errorf("Age %q", rec.Header().Get("Age"))
			}
			c.idle(t)
			if o.count() != 2 {
				t.Errorf("%d backend calls", o.count())
			}
			check(t, c.get("/a"), 200, "HIT", "hello #2")
			// After the stale time, a response is fetched while the
			// client waits.
			*c.now = c.now.Add(91 * time.Second)
			check(t, c.get("/a"), 200, "MISS", "hello #3")
			if s := c.Stats(); s.Stale != 1 || s.Misses != 2 || s.Hits != 1 {
				t.Errorf("stats %+v", s)
			}
		})
	}

	// must-revalidate forbids it.
	o := &origin{header: http.Header{"Cache-Control": {"max-age=60, must-revalidate, stale-while-revalidate=30"}}}
	c := newOriginCache(t, Config{StaleWhileRevalidate: time.Hour}, o)
	c.get("/a")
	*c.now = c.now.Add(70 * time.Second)
	check(t, c.get("/a"), 200, "MISS", "hello #2")
}

func TestStaleIfError(t *testing.T) {
	o := &origin{header: http.Header{"Cache-Control": {"max-age=60, stale-if-error=300"}, "Content-Type": {"text/plain"}}}
	tc := newOriginCache(t, Config{}, o)
	check(t, tc.get("/a"), 200, "MISS", "hello #1")
	o.set(func(o *origin) { o.status = http.StatusBadGateway })
	*tc.now = tc.now.Add(70 * time.Second)
	rec := tc.get("/a")
	check(t, rec, 200, "STALE", "hello #1")
	if rec.Header().Get("Content-Type") != "text/plain" || rec.Header().Get("X-Content-Type-Options") != "" {
		t.Errorf("headers of the error response left: %v", rec.Header())
	}
	// A user with a cookie does not get a response that is not shared.
	check(t, tc.get("/a", "Cookie", "s=1"), 502, "MISS", "backend down\n")

	// Concurrent requests: one asks the backend, the others take the
	// stale response when it fails.
	block := make(chan struct{})
	o.set(func(o *origin) { o.block = block })
	var wg sync.WaitGroup
	recs := make([]*httptest.ResponseRecorder, 5)
	for i := range recs {
		wg.Go(func() { recs[i] = tc.get("/a") })
	}
	for o.count() < 4 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // the others join
	close(block)
	wg.Wait()
	for _, rec := range recs {
		check(t, rec, 200, "STALE", "hello #1")
	}
	if n := o.count(); n != 4 {
		t.Errorf("%d backend calls", n)
	}

	// After stale-if-error, the error.
	o.set(func(o *origin) { o.block = nil })
	*tc.now = tc.now.Add(300 * time.Second)
	check(t, tc.get("/a"), 502, "MISS", "backend down\n")
	if s := tc.Stats(); s.Entries != 0 || s.Stale != 6 {
		t.Errorf("stats %+v", s)
	}

	// A response kept after expiry for its ETag is not served after its
	// stale-if-error time.
	o = &origin{header: http.Header{"Cache-Control": {"max-age=60, stale-if-error=10"}, "Etag": {`"v1"`}}}
	tc = newOriginCache(t, Config{}, o)
	tc.get("/a")
	o.set(func(o *origin) { o.status = http.StatusInternalServerError })
	*tc.now = tc.now.Add(65 * time.Second)
	check(t, tc.get("/a"), 200, "STALE", "hello #1")
	*tc.now = tc.now.Add(10 * time.Second)
	check(t, tc.get("/a"), 500, "MISS", "backend down\n")

	// The default, and a directive that turns it off.
	for cc, want := range map[string]int{"max-age=60": 200, "max-age=60, stale-if-error=0": 503} {
		o := &origin{header: http.Header{"Cache-Control": {cc}}}
		tc := newOriginCache(t, Config{StaleIfError: time.Hour}, o)
		tc.get("/a")
		o.set(func(o *origin) { o.status = http.StatusServiceUnavailable })
		*tc.now = tc.now.Add(10 * time.Minute)
		if rec := tc.get("/a"); rec.Code != want {
			t.Errorf("%s: %d", cc, rec.Code)
		}
	}
}

func gunzip(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestCompress(t *testing.T) {
	text := strings.Repeat("hello ", 500)
	o := &origin{body: text, header: http.Header{
		"Cache-Control": {"max-age=60"}, "Content-Type": {"text/html; charset=utf-8"}, "Etag": {`"v1"`},
	}}
	tc := newOriginCache(t, Config{Compress: true}, o)
	for _, label := range []string{"MISS", "HIT"} {
		rec := tc.get("/a", "Accept-Encoding", "gzip, deflate, br")
		h := rec.Header()
		if rec.Code != 200 || h.Get(Header) != label || h.Get("Content-Encoding") != "gzip" || h.Get("Vary") != "Accept-Encoding" ||
			h.Get("ETag") != `W/"v1"` || h.Get("Content-Length") != fmt.Sprint(rec.Body.Len()) || rec.Body.Len() > 200 {
			t.Fatalf("%s: %d %v, %d bytes", label, rec.Code, h, rec.Body.Len())
		}
		if got := gunzip(t, rec.Body.Bytes()); got != text+" #1" {
			t.Errorf("%s: body %q", label, got)
		}
	}
	for _, ae := range []string{"", "identity", "gzip;q=0, deflate", "br"} {
		rec := tc.get("/a", "Accept-Encoding", ae)
		if rec.Header().Get("Content-Encoding") != "" || rec.Body.String() != text+" #1" ||
			rec.Header().Get("Vary") != "Accept-Encoding" || rec.Header().Get("ETag") != `"v1"` {
			t.Errorf("Accept-Encoding %q: %v", ae, rec.Header())
		}
	}
	if rec := tc.get("/a", "Accept-Encoding", "gzip", "If-None-Match", `W/"v1"`); rec.Code != 304 {
		t.Errorf("conditional: %d", rec.Code)
	}
	if rec := tc.do("HEAD", "/a", "Accept-Encoding", "gzip"); rec.Body.Len() != 0 || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Errorf("HEAD: %v %q", rec.Header(), rec.Body)
	}

	// Not compressed: small, not text, compressed or no-transform, or
	// without Compress.
	for name, change := range map[string]func(o *origin){
		"small":        func(o *origin) { o.body = "hi" },
		"image":        func(o *origin) { o.header.Set("Content-Type", "image/png") },
		"encoded":      func(o *origin) { o.header.Set("Content-Encoding", "br") },
		"no-transform": func(o *origin) { o.header.Set("Cache-Control", "max-age=60, no-transform") },
		"off":          func(o *origin) {},
	} {
		o := &origin{body: text, header: http.Header{"Cache-Control": {"max-age=60"}, "Content-Type": {"text/html"}}}
		change(o)
		tc := newOriginCache(t, Config{Compress: name != "off"}, o)
		tc.get("/a", "Accept-Encoding", "gzip")
		rec := tc.get("/a", "Accept-Encoding", "gzip")
		if rec.Header().Get(Header) != "HIT" || rec.Header().Get("Content-Encoding") != o.header.Get("Content-Encoding") || rec.Header().Get("Vary") != "" {
			t.Errorf("%s: %v", name, rec.Header())
		}
	}
}

func TestAcceptsGzip(t *testing.T) {
	for ae, want := range map[string]bool{
		"":                  false,
		"gzip":              true,
		"GZIP":              true,
		"x-gzip":            true,
		"deflate, gzip":     true,
		"gzip;q=0.5":        true,
		"gzip; q=0":         false,
		"gzip;q=0.0, *":     false,
		"*":                 true,
		"*;q=0":             false,
		"br, identity;q=1":  false,
		"gzip;q=abc":        false,
		"deflate;q=0, gzip": true,
	} {
		if got := acceptsGzip(http.Header{"Accept-Encoding": {ae}}); got != want {
			t.Errorf("%q: %v", ae, got)
		}
	}
}
