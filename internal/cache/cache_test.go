package cache

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// backend answers with the headers in the query (h=Name:Value, repeatable),
// the status in s and a body with a counter, so that tests see which
// response they got.
type backend struct {
	calls atomic.Int64
	// block, if set, holds the responses until it is closed.
	block chan struct{}
	// last has the headers of the last request.
	mu   sync.Mutex
	last http.Header
}

func (b *backend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := b.calls.Add(1)
	b.mu.Lock()
	b.last = r.Header.Clone()
	b.mu.Unlock()
	if b.block != nil {
		<-b.block
	}
	q := r.URL.Query()
	for _, h := range q["h"] {
		k, v, _ := strings.Cut(h, ":")
		w.Header().Add(k, v)
	}
	status := http.StatusOK
	if s := q.Get("s"); s != "" {
		fmt.Sscan(s, &status)
	}
	body := fmt.Sprintf("response %d", n)
	if size := q.Get("size"); size != "" {
		var k int
		fmt.Sscan(size, &k)
		body = strings.Repeat("x", k)
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		w.Write([]byte(body))
	}
}

type testCache struct {
	*Cache
	backend *backend
	handler http.Handler
	now     *time.Time
}

func newTestCache(t *testing.T, cfg Config) *testCache {
	t.Helper()
	cfg.Logger = slog.New(slog.DiscardHandler)
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	b := &backend{}
	return &testCache{Cache: c, backend: b, handler: c.Handler(b), now: &now}
}

func (tc *testCache) do(method, target string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	tc.handler.ServeHTTP(rec, r)
	return rec
}

func (tc *testCache) get(target string, header ...string) *httptest.ResponseRecorder {
	return tc.do("GET", target, header...)
}

func check(t *testing.T, rec *httptest.ResponseRecorder, status int, xcache, body string) {
	t.Helper()
	if rec.Code != status || rec.Header().Get(Header) != xcache || rec.Body.String() != body {
		t.Errorf("got %d %s=%q %q, want %d %q %q", rec.Code, Header, rec.Header().Values(Header), rec.Body, status, xcache, body)
	}
}

const maxAge60 = "/a?h=Cache-Control:max-age=60"

func TestHitAndExpiry(t *testing.T) {
	tc := newTestCache(t, Config{})
	check(t, tc.get(maxAge60), 200, "MISS", "response 1")
	*tc.now = tc.now.Add(30 * time.Second)
	rec := tc.get(maxAge60)
	check(t, rec, 200, "HIT", "response 1")
	if rec.Header().Get("Age") != "30" || rec.Header().Get("Cache-Control") != "max-age=60" || rec.Header().Get("Content-Length") != "10" {
		t.Errorf("headers %v", rec.Header())
	}
	// Another URL, and another host, are other responses.
	check(t, tc.get(maxAge60+"&x=1"), 200, "MISS", "response 2")
	check(t, tc.get("http://other.example"+maxAge60), 200, "MISS", "response 3")

	*tc.now = tc.now.Add(30 * time.Second)
	check(t, tc.get(maxAge60), 200, "MISS", "response 4")
	if s := tc.Stats(); s.Hits != 1 || s.Misses != 4 || s.Entries != 3 {
		t.Errorf("stats %+v", s)
	}
}

func TestLifetime(t *testing.T) {
	date := "Fri, 04 Dec 2026 00:00:00 GMT"
	for _, tc := range []struct {
		name, query string
		fresh       time.Duration // 0: not stored
	}{
		{"max-age", "h=Cache-Control:max-age=60", 60 * time.Second},
		{"s-maxage first", "h=Cache-Control:max-age=600, s-maxage=10", 10 * time.Second},
		{"Age subtracted", "h=Cache-Control:max-age=60&h=Age:50", 10 * time.Second},
		{"Expires", "h=Expires:Fri, 04 Dec 2026 00:02:00 GMT&h=Date:" + date, 2 * time.Minute},
		{"max-age over Expires", "h=Cache-Control:max-age=5&h=Expires:Fri, 04 Dec 2026 00:02:00 GMT", 5 * time.Second},
		{"directives in any case", "h=Cache-Control:Public, Max-Age=\"20\"", 20 * time.Second},
		{"no lifetime", "", 0},
		{"max-age=0", "h=Cache-Control:max-age=0", 0},
		{"older than max-age", "h=Cache-Control:max-age=60&h=Age:60", 0},
		{"invalid Expires", "h=Expires:0", 0},
		{"no-store", "h=Cache-Control:max-age=60, no-store", 0},
		{"private", "h=Cache-Control:private, max-age=60", 0},
		{"no-cache", "h=Cache-Control:no-cache, max-age=60", 0},
		{"Set-Cookie", "h=Cache-Control:max-age=60&h=Set-Cookie:session=1", 0},
		{"Vary *", "h=Cache-Control:max-age=60&h=Vary:*", 0},
		{"404", "h=Cache-Control:max-age=60&s=404", 60 * time.Second},
		{"301", "h=Cache-Control:max-age=60&s=301&h=Location:/b", 60 * time.Second},
		{"302", "h=Cache-Control:max-age=60&s=302&h=Location:/b", 0},
		{"500", "h=Cache-Control:max-age=60&s=500", 0},
		{"206", "h=Cache-Control:max-age=60&s=206", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCache(t, Config{})
			target := "/a?" + strings.ReplaceAll(tc.query, " ", "%20")
			c.get(target)
			if tc.fresh == 0 {
				if c.get(target).Header().Get(Header) != "MISS" || c.backend.calls.Load() != 2 {
					t.Errorf("stored")
				}
				return
			}
			*c.now = c.now.Add(tc.fresh - time.Second)
			if c.get(target).Header().Get(Header) != "HIT" {
				t.Errorf("not fresh after %v", tc.fresh-time.Second)
			}
			*c.now = c.now.Add(time.Second)
			if c.get(target).Header().Get(Header) != "MISS" {
				t.Errorf("fresh after %v", tc.fresh)
			}
		})
	}
}

func TestBypass(t *testing.T) {
	tc := newTestCache(t, Config{Paths: []string{"/static/*", "/logo.png"}})
	for _, r := range []struct {
		method, target string
		header         []string
	}{
		{"POST", "/static/a?h=Cache-Control:max-age=60", nil},
		{"GET", "/static/a?h=Cache-Control:max-age=60", []string{"Range", "bytes=0-1"}},
		{"GET", "/static/a?h=Cache-Control:max-age=60", []string{"Upgrade", "websocket"}},
		{"GET", "/page?h=Cache-Control:max-age=60", nil},
		{"GET", "/logo.png/x?h=Cache-Control:max-age=60", nil},
	} {
		for range 2 {
			if rec := tc.do(r.method, r.target, r.header...); rec.Header().Get(Header) != "BYPASS" {
				t.Errorf("%s %s %v: %s", r.method, r.target, r.header, rec.Header().Get(Header))
			}
		}
	}
	if s := tc.Stats(); s.Entries != 0 || s.Bypasses != 10 || tc.backend.calls.Load() != 10 {
		t.Errorf("stats %+v, %d calls", s, tc.backend.calls.Load())
	}
	check(t, tc.get("/static/a?h=Cache-Control:max-age=60"), 200, "MISS", "response 11")
	check(t, tc.get("/static/a?h=Cache-Control:max-age=60"), 200, "HIT", "response 11")
	check(t, tc.get("/logo.png?h=Cache-Control:max-age=60"), 200, "MISS", "response 12")
	check(t, tc.get("/logo.png?h=Cache-Control:max-age=60"), 200, "HIT", "response 12")
	// A backend's own X-Cache is replaced.
	if rec := tc.get("/page?h=X-Cache:HIT"); strings.Join(rec.Header().Values(Header), ",") != "BYPASS" {
		t.Errorf("X-Cache %q", rec.Header().Values(Header))
	}
}

func TestCredentials(t *testing.T) {
	tc := newTestCache(t, Config{})
	// A response for a client with a cookie is not stored, and a stored
	// response is not served to it, unless the backend says it is shared.
	check(t, tc.get(maxAge60, "Cookie", "session=alice"), 200, "MISS", "response 1")
	check(t, tc.get(maxAge60), 200, "MISS", "response 2")
	check(t, tc.get(maxAge60), 200, "HIT", "response 2")
	check(t, tc.get(maxAge60, "Cookie", "session=alice"), 200, "MISS", "response 3")
	check(t, tc.get(maxAge60, "Authorization", "Bearer x"), 200, "MISS", "response 4")
	check(t, tc.get(maxAge60), 200, "HIT", "response 2")

	for i, cc := range []string{"public, max-age=60", "s-maxage=60"} {
		target := fmt.Sprintf("/shared%d?h=Cache-Control:%s", i, strings.ReplaceAll(cc, " ", "%20"))
		check(t, tc.get(target, "Cookie", "session=alice"), 200, "MISS", fmt.Sprintf("response %d", 5+i))
		check(t, tc.get(target, "Authorization", "Bearer x"), 200, "HIT", fmt.Sprintf("response %d", 5+i))
		check(t, tc.get(target), 200, "HIT", fmt.Sprintf("response %d", 5+i))
	}
}

func TestVary(t *testing.T) {
	tc := newTestCache(t, Config{})
	target := "/a?h=Cache-Control:max-age=60&h=Vary:Accept-Encoding,%20accept-language"
	check(t, tc.get(target, "Accept-Encoding", "gzip"), 200, "MISS", "response 1")
	check(t, tc.get(target, "Accept-Encoding", "br"), 200, "MISS", "response 2")
	check(t, tc.get(target, "Accept-Encoding", "gzip"), 200, "HIT", "response 1")
	check(t, tc.get(target, "Accept-Encoding", "br"), 200, "HIT", "response 2")
	check(t, tc.get(target, "Accept-Encoding", "gzip", "Accept-Language", "ja"), 200, "MISS", "response 3")
	check(t, tc.get(target), 200, "MISS", "response 4")
	check(t, tc.get(target), 200, "HIT", "response 4")
	if s := tc.Stats(); s.Entries != 4 {
		t.Errorf("stats %+v", s)
	}
	// The backend no longer varies: the variants are replaced.
	tc.get("/a?h=Cache-Control:max-age=60&h=Vary:Accept-Encoding,%20accept-language", "Accept-Encoding", "x")
	if s := tc.Stats(); s.Entries != 5 {
		t.Errorf("stats %+v", s)
	}
}

func TestHead(t *testing.T) {
	tc := newTestCache(t, Config{})
	check(t, tc.do("HEAD", maxAge60), 200, "MISS", "")
	check(t, tc.do("HEAD", maxAge60), 200, "MISS", "")
	check(t, tc.get(maxAge60), 200, "MISS", "response 3")
	rec := tc.do("HEAD", maxAge60)
	check(t, rec, 200, "HIT", "")
	if rec.Header().Get("Content-Length") != "10" {
		t.Errorf("headers %v", rec.Header())
	}
}

func TestConditional(t *testing.T) {
	tc := newTestCache(t, Config{})
	target := `/a?h=Cache-Control:max-age=60&h=ETag:"v1"&h=Last-Modified:Thu,%2003%20Dec%202026%2000:00:00%20GMT&h=Content-Type:text/plain`
	// On a miss, the backend gets no conditions, so that the whole
	// response can be stored; the client still gets 304.
	rec := tc.get(target, "If-None-Match", `"v1"`)
	check(t, rec, 304, "MISS", "")
	if tc.backend.last.Get("If-None-Match") != "" || rec.Header().Get("ETag") != `"v1"` || rec.Header().Get("Content-Type") != "" {
		t.Errorf("backend got %v; client got %v", tc.backend.last, rec.Header())
	}
	for _, h := range [][]string{
		{"If-None-Match", `"v1"`},
		{"If-None-Match", `"v0", W/"v1"`},
		{"If-None-Match", "*"},
		{"If-Modified-Since", "Thu, 03 Dec 2026 00:00:00 GMT"},
		{"If-Modified-Since", "Fri, 04 Dec 2026 00:00:00 GMT"},
	} {
		if rec := tc.get(target, h...); rec.Code != 304 || rec.Header().Get(Header) != "HIT" || rec.Header().Get("Content-Length") != "" {
			t.Errorf("%v: %d %v", h, rec.Code, rec.Header())
		}
	}
	for _, h := range [][]string{
		{"If-None-Match", `"v0"`},
		// If-None-Match comes first.
		{"If-None-Match", `"v0"`, "If-Modified-Since", "Fri, 04 Dec 2026 00:00:00 GMT"},
		{"If-Modified-Since", "Wed, 02 Dec 2026 00:00:00 GMT"},
		{"If-Modified-Since", "yesterday"},
	} {
		check(t, tc.get(target, h...), 200, "HIT", "response 1")
	}
	if n := tc.backend.calls.Load(); n != 1 {
		t.Errorf("%d backend calls", n)
	}
}

func TestSizes(t *testing.T) {
	tc := newTestCache(t, Config{MaxSize: 4500, MaxObjectSize: 1000})
	big := "/big?h=Cache-Control:max-age=60&size=1001"
	if rec := tc.get(big); rec.Code != 200 || rec.Body.Len() != 1001 || rec.Header().Get(Header) != "MISS" {
		t.Errorf("large response: %d %d", rec.Code, rec.Body.Len())
	}
	if tc.get(big).Header().Get(Header) != "MISS" {
		t.Error("large response stored")
	}
	// Each takes about 1350 bytes, so 3 fit. The least recently used
	// goes first.
	target := func(i int) string { return fmt.Sprintf("/%d?h=Cache-Control:max-age=60&size=1000", i) }
	for i := range 3 {
		tc.get(target(i))
	}
	tc.get(target(0))
	tc.get(target(3))
	if s := tc.Stats(); s.Entries != 3 || s.Evictions != 1 || s.Size > s.MaxSize {
		t.Errorf("stats %+v", s)
	}
	for _, i := range []int{0, 2, 3} {
		if got := tc.get(target(i)).Header().Get(Header); got != "HIT" {
			t.Errorf("/%d: %s", i, got)
		}
	}
	if got := tc.get(target(1)).Header().Get(Header); got != "MISS" {
		t.Errorf("/1: %s", got)
	}
}

// truncating writes less than its Content-Length, like a backend that
// went away.
type truncating struct{}

func (truncating) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "max-age=60")
	w.Header().Set("Content-Length", "100")
	w.Write([]byte("partial"))
}

func TestIncompleteResponseNotStored(t *testing.T) {
	c, _ := New(Config{Logger: slog.New(slog.DiscardHandler)})
	h := c.Handler(truncating{})
	for range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/a", nil))
		if rec.Body.String() != "partial" || rec.Header().Get(Header) != "MISS" {
			t.Errorf("%q %v", rec.Body, rec.Header())
		}
	}
	if c.Stats().Entries != 0 {
		t.Error("stored")
	}
	// A panic, as of the proxy when the backend fails, stores nothing and
	// lets the waiting requests go on.
	h = c.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		w.Write([]byte("partial"))
		panic(http.ErrAbortHandler)
	}))
	func() {
		defer func() { recover() }()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/b", nil))
	}()
	if c.Stats().Entries != 0 || len(c.inflight) != 0 {
		t.Errorf("after a panic: %+v, %d in flight", c.Stats(), len(c.inflight))
	}
}

func TestCoalescing(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		calls        int64
	}{
		{"cacheable", maxAge60, 1},
		// The waiting requests go on as soon as the response is known not
		// to be stored, and get their own.
		{"not cacheable", "/a?h=Cache-Control:no-store", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCache(t, Config{})
			c.backend.block = make(chan struct{})
			var wg sync.WaitGroup
			recs := make([]*httptest.ResponseRecorder, 5)
			for i := range recs {
				wg.Go(func() { recs[i] = c.get(tc.target) })
			}
			// Let the requests arrive, then the first response go.
			for c.backend.calls.Load() < 1 {
				time.Sleep(time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			close(c.backend.block)
			wg.Wait()
			if n := c.backend.calls.Load(); n != tc.calls {
				t.Errorf("%d backend calls, want %d", n, tc.calls)
			}
			for _, rec := range recs {
				if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "response ") {
					t.Errorf("%d %q", rec.Code, rec.Body)
				}
			}
		})
	}
}

func TestPurgeAndAdmin(t *testing.T) {
	tc := newTestCache(t, Config{})
	for _, target := range []string{"/static/a.css", "/static/b.js", "/index.html", "http://other.example/static/a.css"} {
		tc.get(target + "?h=Cache-Control:max-age=60")
	}
	admin := tc.AdminHandler()
	do := func(method, target string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		admin.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
		var v map[string]any
		json.Unmarshal(rec.Body.Bytes(), &v)
		return rec.Code, v
	}
	if code, v := do("GET", "/cache/stats"); code != 200 || v["entries"] != 4.0 || v["misses"] != 4.0 {
		t.Errorf("stats: %d %v", code, v)
	}
	if code, v := do("POST", "/cache/purge?path=/static/*&host=Example.com"); code != 200 || v["purged"] != 2.0 {
		t.Errorf("purge: %d %v", code, v)
	}
	check(t, tc.get("/static/a.css?h=Cache-Control:max-age=60"), 200, "MISS", "response 5")
	check(t, tc.get("http://other.example/static/a.css?h=Cache-Control:max-age=60"), 200, "HIT", "response 4")
	if _, v := do("POST", "/cache/purge?path=/index.html"); v["purged"] != 1.0 {
		t.Errorf("purge one: %v", v)
	}
	if _, v := do("POST", "/cache/purge?path=/*"); v["purged"] != 2.0 || tc.Stats().Entries != 0 || tc.Stats().Size != 0 {
		t.Errorf("purge all: %v %+v", v, tc.Stats())
	}
	for _, target := range []string{"/cache/purge", "/cache/purge?path=static"} {
		if code, _ := do("POST", target); code != 400 {
			t.Errorf("%s: %d", target, code)
		}
	}
	if code, _ := do("GET", "/cache/purge?path=/*"); code != 405 {
		t.Errorf("GET purge: %d", code)
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	for _, cfg := range []Config{
		{MaxSize: -1},
		{MaxSize: 100, MaxObjectSize: 101},
		{Paths: []string{"static/*"}},
		{Paths: []string{"/a*/b"}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("New(%+v) succeeded", cfg)
		}
	}
}

func TestParseSize(t *testing.T) {
	for s, want := range map[string]int64{"0": 0, "1024": 1024, "256MB": 256 << 20, "10 mb": 10 << 20, "512KiB": 512 << 10, "1G": 1 << 30, "7B": 7} {
		if got, err := ParseSize(s); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v, want %d", s, got, err, want)
		}
	}
	for _, s := range []string{"", "MB", "-1MB", "1.5GB", "1TB", "99999999999GB"} {
		if _, err := ParseSize(s); err == nil {
			t.Errorf("ParseSize(%q) succeeded", s)
		}
	}
}

// TestStreamingAndUpgrade checks that responses that are not stored are
// passed on as they come, and that connections can still be taken over.
func TestStreamingAndUpgrade(t *testing.T) {
	c, _ := New(Config{Logger: slog.New(slog.DiscardHandler)})
	release := make(chan struct{})
	srv := httptest.NewServer(c.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			conn, buf, err := http.NewResponseController(w).Hijack()
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: test\r\nConnection: Upgrade\r\n\r\nhello")
			buf.Flush()
			conn.Close()
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte("data: 1\n\n"))
		http.NewResponseController(w).Flush()
		<-release
	})))
	defer srv.Close()
	defer close(release)

	resp, err := http.Get(srv.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 9)
	if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "data: 1\n\n" || resp.Header.Get(Header) != "MISS" {
		t.Errorf("event before the end of the response: %q %v %v", buf, err, resp.Header)
	}

	req, _ := http.NewRequest("GET", srv.URL+"/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "test")
	up, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Body.Close()
	body, _ := io.ReadAll(up.Body)
	if up.StatusCode != http.StatusSwitchingProtocols || string(body) != "hello" {
		t.Errorf("upgrade: %d %q", up.StatusCode, body)
	}
}
