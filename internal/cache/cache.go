// Package cache is a shared HTTP cache in front of the backends, like the
// cache of a CDN node. It stores the responses that the backend allows
// shared caches to store (RFC 9111) in memory, serves them until they
// expire, and lets only one request at a time fetch a missing response.
//
// It is deliberately conservative: only responses with an explicit
// lifetime (s-maxage, max-age or Expires) are stored, never responses that
// set cookies, and responses to requests with credentials (Cookie,
// Authorization) only if the backend marks them as shared (public or
// s-maxage).
//
// Expired responses are reused: they are revalidated with the backend
// (If-None-Match, If-Modified-Since), served while they are fetched again
// in the background (stale-while-revalidate) and served when the backend
// fails (stale-if-error), as RFC 5861 describes. With Config.Compress, a
// gzip copy of compressible responses is stored and sent to the clients
// that accept it.
package cache

import (
	"bytes"
	"compress/gzip"
	"container/list"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Header tells clients how a request was served: HIT (from the cache),
// MISS (fetched from the backend), REVALIDATED (an expired response that
// the backend confirmed with 304), STALE (an expired response, while it is
// fetched again or because the backend failed) or BYPASS (not cacheable,
// such as a POST, a Range request or a path that is not cached).
const Header = "X-Cache"

// Defaults of Config.
const (
	DefaultMaxSize       = 256 << 20
	DefaultMaxObjectSize = 10 << 20
)

// cacheableStatus are the status codes whose responses are stored; other
// responses, such as redirects that may depend on the client, errors of
// the backend and partial content, are passed on.
var cacheableStatus = map[int]bool{
	http.StatusOK: true, http.StatusNonAuthoritativeInfo: true, http.StatusNoContent: true,
	http.StatusMultipleChoices: true, http.StatusMovedPermanently: true, http.StatusPermanentRedirect: true,
	http.StatusNotFound: true, http.StatusGone: true,
}

// minCompressSize is the smallest body that is compressed; for smaller
// ones, the saving is not worth it.
const minCompressSize = 1024

// entryOverhead approximates the memory of an entry besides its body and
// headers.
const entryOverhead = 256

// Config configures a Cache.
type Config struct {
	// MaxSize is the memory for all responses, in bytes. Zero means
	// DefaultMaxSize. The least recently used responses are removed first.
	MaxSize int64
	// MaxObjectSize is the largest response body that is stored, in bytes.
	// Larger responses are passed on. Zero means DefaultMaxObjectSize.
	MaxObjectSize int64
	// Paths are the URL paths whose responses may be cached: exact paths,
	// or prefixes ending in "*", e.g. "/static/*". Empty means all paths.
	Paths []string
	// StaleWhileRevalidate is how long after a response expires it is
	// still served while it is fetched again in the background, for
	// responses without a stale-while-revalidate directive, which
	// otherwise applies.
	StaleWhileRevalidate time.Duration
	// StaleIfError is how long after a response expires it is served when
	// the backend fails (500, 502, 503 or 504, which includes a backend
	// that cannot be reached), for responses without a stale-if-error
	// directive, which otherwise applies.
	StaleIfError time.Duration
	// Compress stores a gzip copy of compressible responses (text, JSON,
	// JavaScript, XML, SVG and the like, of at least 1 KiB, that the
	// backend did not compress) and sends it to the clients that accept
	// gzip.
	Compress bool
	// Logger is the operational log. Nil uses slog.Default().
	Logger *slog.Logger
}

// Cache is a shared HTTP cache. It is safe for concurrent use.
type Cache struct {
	maxSize, maxObject int64
	paths              []string
	staleWhile         time.Duration
	staleError         time.Duration
	compress           bool
	logger             *slog.Logger
	now                func() time.Time // for tests

	mu       sync.Mutex
	lru      *list.List // of *entry, most recently used first
	keys     map[string]*variants
	size     int64
	inflight map[string]*flight

	hits, misses, bypasses, evictions atomic.Int64
	stale, revalidated                atomic.Int64
}

// variants are the stored responses of a URL: one, or one per value of the
// request headers named by Vary.
type variants struct {
	vary []string // canonical header names, sorted
	m    map[string]*list.Element
}

type entry struct {
	key, variant string
	host, path   string // for purging
	status       int
	header       http.Header
	body         []byte
	gz           []byte // body compressed with gzip, or nil
	stored       time.Time
	expires      time.Time
	staleWhile   time.Time     // until then served while it is fetched again
	staleError   time.Time     // until then served when the backend fails
	initialAge   time.Duration // the Age of the response when it was stored
	shared       bool          // public or s-maxage: may be served to requests with credentials
	size         int64
}

// keep reports whether an expired entry may still be used at now: served
// stale, or revalidated with its ETag or Last-Modified.
func (e *entry) keep(now time.Time) bool {
	return now.Before(e.staleWhile) || now.Before(e.staleError) ||
		e.header.Get("ETag") != "" || e.header.Get("Last-Modified") != ""
}

// flight is a fetch of a missing response that other requests wait for.
type flight struct {
	done chan struct{}
	once sync.Once
	// failed is set before done is closed if the backend failed and a
	// stale response was served instead.
	failed bool
}

func (f *flight) release() { f.once.Do(func() { close(f.done) }) }

// New returns a Cache.
func New(cfg Config) (*Cache, error) {
	if cfg.MaxSize < 0 || cfg.MaxObjectSize < 0 {
		return nil, errors.New("cache: sizes must not be negative")
	}
	if cfg.StaleWhileRevalidate < 0 || cfg.StaleIfError < 0 {
		return nil, errors.New("cache: stale durations must not be negative")
	}
	c := &Cache{
		maxSize:    cfg.MaxSize,
		maxObject:  cfg.MaxObjectSize,
		staleWhile: cfg.StaleWhileRevalidate,
		staleError: cfg.StaleIfError,
		compress:   cfg.Compress,
		logger:     cfg.Logger,
		now:        time.Now,
		lru:        list.New(),
		keys:       map[string]*variants{},
		inflight:   map[string]*flight{},
	}
	if c.maxSize == 0 {
		c.maxSize = DefaultMaxSize
	}
	if c.maxObject == 0 {
		c.maxObject = DefaultMaxObjectSize
	}
	if c.maxObject > c.maxSize {
		return nil, fmt.Errorf("cache: the largest response (%d bytes) must not exceed the cache size (%d bytes)", c.maxObject, c.maxSize)
	}
	for _, p := range cfg.Paths {
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("cache: invalid path %q: must start with /", p)
		}
		if i := strings.IndexByte(p, '*'); i >= 0 && i != len(p)-1 {
			return nil, fmt.Errorf("cache: invalid path %q: * only at the end", p)
		}
	}
	c.paths = cfg.Paths
	if c.logger == nil {
		c.logger = slog.Default()
	}
	return c, nil
}

// MaxSize returns the memory for all responses, in bytes.
func (c *Cache) MaxSize() int64 { return c.maxSize }

// MaxObjectSize returns the largest response body that is stored.
func (c *Cache) MaxObjectSize() int64 { return c.maxObject }

// matchPath reports whether path matches a pattern: the same path, or a
// prefix ending in "*".
func matchPath(pattern, path string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(path, prefix)
	}
	return pattern == path
}

// cacheableRequest reports whether a response to r may come from the
// cache. The Cache-Control of requests is ignored, as at most CDNs, so
// that clients cannot make every request go to the backend.
func (c *Cache) cacheableRequest(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	// Partial content and WebSocket upgrades go to the backend.
	if r.Header.Get("Range") != "" || r.Header.Get("Upgrade") != "" {
		return false
	}
	if len(c.paths) == 0 {
		return true
	}
	return slices.ContainsFunc(c.paths, func(p string) bool { return matchPath(p, r.URL.Path) })
}

// credentialed reports whether r has credentials, so that a response may
// be meant for its user only.
func credentialed(r *http.Request) bool {
	return r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != ""
}

// primaryKey identifies the URL of a request.
func primaryKey(r *http.Request) string {
	return strings.ToLower(r.Host) + " " + r.URL.RequestURI()
}

// variantKey identifies the values of the request headers that a response
// varies by.
func variantKey(vary []string, h http.Header) string {
	var b strings.Builder
	for _, name := range vary {
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(strings.Join(h.Values(name), ","))
		b.WriteByte('\n')
	}
	return b.String()
}

// Handler serves cacheable requests from the cache and passes the others,
// and missing responses, to next.
func (c *Cache) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !c.cacheableRequest(r) {
			c.bypass(w, r, next)
			return
		}
		key := primaryKey(r)
		e, fresh := c.lookup(key, r.Header)
		if e != nil && credentialed(r) && !e.shared {
			// The stored response was made without credentials and may not
			// be what this user should get.
			e = nil
		}
		switch {
		case e != nil && fresh:
			c.hits.Add(1)
			c.write(w, r, e, "HIT")
			return
		case e != nil && c.now().Before(e.staleWhile):
			c.stale.Add(1)
			c.write(w, r, e, "STALE")
			c.refresh(r, key, next, e)
			return
		case r.Method == http.MethodHead:
			// Not stored: a HEAD response has no body to serve a GET from.
			c.misses.Add(1)
			next.ServeHTTP(&labelWriter{ResponseWriter: w, label: "MISS"}, r)
			return
		}
		f, leader := c.join(key)
		if !leader {
			// Another request is fetching the response: wait for it.
			select {
			case <-f.done:
			case <-r.Context().Done():
				return
			}
			if f.failed && e != nil && c.now().Before(e.staleError) {
				c.stale.Add(1)
				c.write(w, r, e, "STALE")
				return
			}
			if c.serveCached(w, r, key) {
				return
			}
			c.fetch(w, r, key, next, nil, e)
			return
		}
		defer c.leave(key, f)
		c.fetch(w, r, key, next, f, e)
	})
}

// refresh fetches a response again in the background, unless it is being
// fetched already, while its stale copy e is served.
func (c *Cache) refresh(r *http.Request, key string, next http.Handler, e *entry) {
	f, leader := c.join(key)
	if !leader {
		return
	}
	req := r.Clone(context.WithoutCancel(r.Context()))
	req.Method = http.MethodGet
	req.Body, req.ContentLength = http.NoBody, 0
	go func() {
		defer c.leave(key, f)
		defer func() {
			// The proxy aborts with http.ErrAbortHandler when the backend
			// breaks off; nothing is sent to a client here.
			if v := recover(); v != nil && v != http.ErrAbortHandler {
				c.logger.Error("cache: background refresh failed", "url", key, "panic", v)
			}
		}()
		c.fetch(&discardWriter{h: http.Header{}}, req, key, next, f, e)
	}()
}

// discardWriter takes the response of a background refresh.
type discardWriter struct{ h http.Header }

func (d *discardWriter) Header() http.Header         { return d.h }
func (d *discardWriter) Write(b []byte) (int, error) { return len(b), nil }
func (d *discardWriter) WriteHeader(int)             {}

func (c *Cache) bypass(w http.ResponseWriter, r *http.Request, next http.Handler) {
	c.bypasses.Add(1)
	next.ServeHTTP(&labelWriter{ResponseWriter: w, label: "BYPASS"}, r)
}

// labelWriter sets Header when the response starts, replacing one of the
// backend. Its Unwrap lets the proxy flush and hijack connections, e.g.
// for WebSocket.
type labelWriter struct {
	http.ResponseWriter
	label string
	done  bool
}

func (lw *labelWriter) WriteHeader(code int) {
	if !lw.done && code >= 200 {
		lw.done = true
		lw.Header().Set(Header, lw.label)
	}
	lw.ResponseWriter.WriteHeader(code)
}

func (lw *labelWriter) Write(b []byte) (int, error) {
	if !lw.done {
		lw.WriteHeader(http.StatusOK)
	}
	return lw.ResponseWriter.Write(b)
}

func (lw *labelWriter) Flush() { http.NewResponseController(lw.ResponseWriter).Flush() }

func (lw *labelWriter) Unwrap() http.ResponseWriter { return lw.ResponseWriter }

// serveCached serves r from the cache if it has a fresh response for it,
// and reports whether it did.
func (c *Cache) serveCached(w http.ResponseWriter, r *http.Request, key string) bool {
	e, fresh := c.lookup(key, r.Header)
	if e == nil || !fresh || credentialed(r) && !e.shared {
		return false
	}
	c.hits.Add(1)
	c.write(w, r, e, "HIT")
	return true
}

// join returns the fetch of key in progress, or starts one; leader reports
// whether the caller fetches.
func (c *Cache) join(key string) (f *flight, leader bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if f, ok := c.inflight[key]; ok {
		return f, false
	}
	f = &flight{done: make(chan struct{})}
	c.inflight[key] = f
	return f, true
}

func (c *Cache) leave(key string, f *flight) {
	f.release()
	c.mu.Lock()
	if c.inflight[key] == f {
		delete(c.inflight, key)
	}
	c.mu.Unlock()
}

// lookup returns the response for a request with header h, and whether it
// is fresh. An expired response is returned while it may be served stale
// or revalidated, and removed otherwise.
func (c *Cache) lookup(key string, h http.Header) (e *entry, fresh bool) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.keys[key]
	if v == nil {
		return nil, false
	}
	el := v.m[variantKey(v.vary, h)]
	if el == nil {
		return nil, false
	}
	e = el.Value.(*entry)
	fresh = now.Before(e.expires)
	if !fresh && !e.keep(now) {
		c.remove(el)
		return nil, false
	}
	c.lru.MoveToFront(el)
	return e, fresh
}

// fetch gets the response from next, passes it on and stores it if it may
// be. f, if not nil, is released as soon as it is known whether the
// response is stored, so that the requests waiting for it go on. stale, if
// not nil, is the expired response for r: it is revalidated with its
// validators, and served if the backend fails within its stale-if-error
// time.
func (c *Cache) fetch(w http.ResponseWriter, r *http.Request, key string, next http.Handler, f *flight, stale *entry) {
	// The backend must send the whole response to store it; the
	// conditions of the client are evaluated here.
	orig := r
	r = r.Clone(r.Context())
	r.Header.Del("If-None-Match")
	r.Header.Del("If-Modified-Since")
	rec := &recorder{w: w, c: c, req: r, orig: orig, max: c.maxObject, f: f, stale: stale}
	if stale != nil {
		if etag := stale.header.Get("ETag"); etag != "" {
			r.Header.Set("If-None-Match", etag)
		}
		if lm := stale.header.Get("Last-Modified"); lm != "" {
			r.Header.Set("If-Modified-Since", lm)
		}
		rec.base = w.Header().Clone()
	}
	_, rec.background = w.(*discardWriter)
	defer rec.release()
	next.ServeHTTP(rec, r)
	rec.finish(key)
}

// write sends a stored response, compressed if it has a gzip copy and the
// client accepts gzip.
func (c *Cache) write(w http.ResponseWriter, r *http.Request, e *entry, label string) {
	h := w.Header()
	for k, v := range e.header {
		h[k] = slices.Clone(v)
	}
	if label != "MISS" {
		age := e.initialAge + c.now().Sub(e.stored)
		h.Set("Age", strconv.FormatInt(int64(age/time.Second), 10))
	}
	h.Set(Header, label)
	body := e.body
	if e.gz != nil && !varies(h, "Accept-Encoding") {
		// Both representations: caches after this one must tell them apart.
		h.Add("Vary", "Accept-Encoding")
	}
	if e.gz != nil && acceptsGzip(r.Header) {
		body = e.gz
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Length", strconv.Itoa(len(body)))
		// Another representation: its ETag is weak, as at nginx, so that
		// the conditions still match with the weak comparison.
		if etag := h.Get("ETag"); etag != "" && !strings.HasPrefix(etag, "W/") {
			h.Set("ETag", "W/"+etag)
		}
	}
	if e.status == http.StatusOK && notModified(r.Header, h) {
		writeNotModified(w)
		return
	}
	w.WriteHeader(e.status)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

// varies reports whether the Vary of h names the header name.
func varies(h http.Header, name string) bool {
	for _, v := range h.Values("Vary") {
		for n := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(n), name) {
				return true
			}
		}
	}
	return false
}

// acceptsGzip reports whether a request's Accept-Encoding allows gzip.
func acceptsGzip(h http.Header) bool {
	star := false
	for _, v := range h.Values("Accept-Encoding") {
		for part := range strings.SplitSeq(v, ",") {
			name, params, _ := strings.Cut(part, ";")
			ok := true
			if q, found := strings.CutPrefix(strings.TrimSpace(params), "q="); found {
				f, err := strconv.ParseFloat(strings.TrimSpace(q), 64)
				ok = err == nil && f > 0
			}
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "gzip", "x-gzip":
				return ok
			case "*":
				star = ok
			}
		}
	}
	return star
}

// compressible reports whether a response is worth compressing.
func compressible(h http.Header, body []byte) bool {
	if len(body) < minCompressSize || h.Get("Content-Encoding") != "" {
		return false
	}
	if _, ok := parseCacheControl(h.Values("Cache-Control"))["no-transform"]; ok {
		return false
	}
	t, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		return false
	}
	switch {
	case strings.HasPrefix(t, "text/"), strings.HasSuffix(t, "+json"), strings.HasSuffix(t, "+xml"):
		return true
	}
	switch t {
	case "application/json", "application/javascript", "application/ecmascript", "application/xml",
		"application/wasm", "image/x-icon", "font/ttf", "font/otf", "application/vnd.ms-fontobject":
		return true
	}
	return false
}

func gzipBody(body []byte) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write(body)
	zw.Close()
	return b.Bytes()
}

// writeNotModified sends 304 with the headers already set, except those of
// the body (RFC 9110, section 15.4.5).
func writeNotModified(w http.ResponseWriter) {
	h := w.Header()
	for _, k := range []string{"Content-Length", "Content-Type", "Content-Encoding", "Content-Language", "Content-Range", "Transfer-Encoding"} {
		h.Del(k)
	}
	w.WriteHeader(http.StatusNotModified)
}

// notModified evaluates If-None-Match, or else If-Modified-Since, of a GET
// or HEAD request against the headers of a response.
func notModified(req, resp http.Header) bool {
	if inm := req.Get("If-None-Match"); inm != "" {
		etag := resp.Get("ETag")
		for t := range strings.SplitSeq(inm, ",") {
			t = strings.TrimSpace(t)
			// Weak comparison.
			if t == "*" || etag != "" && strings.TrimPrefix(t, "W/") == strings.TrimPrefix(etag, "W/") {
				return true
			}
		}
		return false
	}
	ims, err := http.ParseTime(req.Get("If-Modified-Since"))
	if err != nil {
		return false
	}
	lm, err := http.ParseTime(resp.Get("Last-Modified"))
	return err == nil && !lm.After(ims)
}

// policy is what a response allows a shared cache.
type policy struct {
	ttl        time.Duration
	initialAge time.Duration
	shared     bool
	vary       []string
	// staleWhile and staleError are the stale-while-revalidate and
	// stale-if-error directives, or -1 if absent; noStale is set by
	// must-revalidate and proxy-revalidate, which forbid serving the
	// response stale.
	staleWhile, staleError time.Duration
	noStale                bool
}

// storable returns how a response may be stored, and false if it may not.
// withCredentials is whether the request had credentials.
func storable(status int, h http.Header, now time.Time, withCredentials bool) (policy, bool) {
	p := policy{staleWhile: -1, staleError: -1}
	if !cacheableStatus[status] || h.Get("Set-Cookie") != "" || h.Get("Content-Range") != "" {
		return p, false
	}
	cc := parseCacheControl(h.Values("Cache-Control"))
	for _, d := range []string{"no-store", "private", "no-cache"} {
		if _, ok := cc[d]; ok {
			return p, false
		}
	}
	_, public := cc["public"]
	sMaxAge, hasSMaxAge := cc["s-maxage"]
	p.shared = public || hasSMaxAge
	if withCredentials && !p.shared {
		return p, false
	}
	for _, v := range h.Values("Vary") {
		for name := range strings.SplitSeq(v, ",") {
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			if name == "*" {
				return p, false
			}
			if name != "" && !slices.Contains(p.vary, name) {
				p.vary = append(p.vary, name)
			}
		}
	}
	slices.Sort(p.vary)

	switch maxAge, hasMaxAge := cc["max-age"]; {
	case hasSMaxAge:
		p.ttl = seconds(sMaxAge)
	case hasMaxAge:
		p.ttl = seconds(maxAge)
	case h.Get("Expires") != "":
		expires, err := http.ParseTime(h.Get("Expires"))
		if err != nil {
			return p, false // invalid means already expired
		}
		date, err := http.ParseTime(h.Get("Date"))
		if err != nil {
			date = now
		}
		p.ttl = expires.Sub(date)
	}
	if v, ok := cc["stale-while-revalidate"]; ok {
		p.staleWhile = seconds(v)
	}
	if v, ok := cc["stale-if-error"]; ok {
		p.staleError = seconds(v)
	}
	_, mustRevalidate := cc["must-revalidate"]
	_, proxyRevalidate := cc["proxy-revalidate"]
	p.noStale = mustRevalidate || proxyRevalidate
	if age, err := strconv.ParseInt(h.Get("Age"), 10, 64); err == nil && age > 0 {
		p.initialAge = time.Duration(age) * time.Second
	}
	if p.ttl-p.initialAge <= 0 {
		return p, false
	}
	return p, true
}

// seconds parses a delta-seconds value; invalid values are 0.
func seconds(s string) time.Duration {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return time.Duration(min(n, 1<<31)) * time.Second
}

// parseCacheControl returns the directives, lowercased, with their values.
func parseCacheControl(values []string) map[string]string {
	cc := map[string]string{}
	for _, v := range values {
		for d := range strings.SplitSeq(v, ",") {
			name, value, _ := strings.Cut(strings.TrimSpace(d), "=")
			name = strings.ToLower(strings.TrimSpace(name))
			if name != "" {
				cc[name] = strings.Trim(strings.TrimSpace(value), `"`)
			}
		}
	}
	return cc
}

// newEntry returns the entry of a response to req. prev, if not nil, is the
// entry it replaces with the same body, whose gzip copy is reused.
func (c *Cache) newEntry(key string, req *http.Request, status int, header http.Header, body []byte, p policy, prev *entry) *entry {
	now := c.now()
	header.Del(Header)
	header.Del("Age")
	e := &entry{
		key:        key,
		variant:    variantKey(p.vary, req.Header),
		host:       strings.ToLower(req.Host),
		path:       req.URL.Path,
		status:     status,
		header:     header,
		body:       body,
		stored:     now,
		expires:    now.Add(p.ttl - p.initialAge),
		initialAge: p.initialAge,
		shared:     p.shared,
	}
	if !p.noStale {
		e.staleWhile = e.expires.Add(orDefault(p.staleWhile, c.staleWhile))
		e.staleError = e.expires.Add(orDefault(p.staleError, c.staleError))
	}
	switch {
	case prev != nil:
		e.gz = prev.gz
	case c.compress && compressible(header, body):
		if gz := gzipBody(body); len(gz) < len(body) {
			e.gz = gz
		}
	}
	e.size = int64(len(e.body)+len(e.gz)+len(key)+len(e.variant)) + headerSize(header) + entryOverhead
	return e
}

// orDefault returns the duration of a directive, or def if it is absent
// (-1).
func orDefault(directive, def time.Duration) time.Duration {
	if directive >= 0 {
		return directive
	}
	return def
}

// store adds a response, replacing the one of the same URL and variant,
// and removes the least recently used responses beyond the cache size.
func (c *Cache) store(e *entry, vary []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.keys[e.key]
	if v != nil && !slices.Equal(v.vary, vary) {
		// The backend changed what the response varies by.
		for _, el := range v.m {
			c.remove(el)
		}
		v = nil
	}
	if v == nil {
		v = &variants{vary: vary, m: map[string]*list.Element{}}
	}
	if old := v.m[e.variant]; old != nil {
		c.remove(old) // which drops v from c.keys if old was its only variant
	}
	c.keys[e.key] = v
	v.m[e.variant] = c.lru.PushFront(e)
	c.size += e.size
	for c.size > c.maxSize {
		c.remove(c.lru.Back())
		c.evictions.Add(1)
	}
}

// remove removes a response. c.mu must be held.
func (c *Cache) remove(el *list.Element) {
	e := c.lru.Remove(el).(*entry)
	c.size -= e.size
	if v := c.keys[e.key]; v != nil && v.m[e.variant] == el {
		delete(v.m, e.variant)
		if len(v.m) == 0 {
			delete(c.keys, e.key)
		}
	}
}

// removeEntry removes e if it is still stored.
func (c *Cache) removeEntry(e *entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v := c.keys[e.key]; v != nil {
		if el := v.m[e.variant]; el != nil && el.Value == e {
			c.remove(el)
		}
	}
}

// Purge removes the responses whose path matches pattern (a path, or a
// prefix ending in "*"; "/*" is everything) and, if host is not empty,
// whose host is host. It returns how many it removed.
func (c *Cache) Purge(host, pattern string) int {
	host = strings.ToLower(host)
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for el := c.lru.Front(); el != nil; {
		next := el.Next()
		e := el.Value.(*entry)
		if (host == "" || e.host == host) && matchPath(pattern, e.path) {
			c.remove(el)
			n++
		}
		el = next
	}
	return n
}

// Stats are counts of a Cache.
type Stats struct {
	Entries   int   `json:"entries"`
	Size      int64 `json:"size"`
	MaxSize   int64 `json:"max_size"`
	Hits      int64 `json:"hits"`
	Misses    int64 `json:"misses"`
	Bypasses  int64 `json:"bypasses"`
	Evictions int64 `json:"evictions"`
	// Stale counts the expired responses served (X-Cache: STALE), and
	// Revalidated the expired responses that the backend confirmed with
	// 304 (X-Cache: REVALIDATED).
	Stale       int64 `json:"stale"`
	Revalidated int64 `json:"revalidated"`
}

// Stats returns the counts since the start.
func (c *Cache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Stats{
		Entries:     c.lru.Len(),
		Size:        c.size,
		MaxSize:     c.maxSize,
		Hits:        c.hits.Load(),
		Misses:      c.misses.Load(),
		Bypasses:    c.bypasses.Load(),
		Evictions:   c.evictions.Load(),
		Stale:       c.stale.Load(),
		Revalidated: c.revalidated.Load(),
	}
}

// recorder passes a response on to the client, or, if it may be stored,
// holds it back until it is complete. A response that becomes larger than
// max is passed on from then on, and not stored. With a stale response, a
// 304 of the backend revalidates it, and an error of the backend is
// replaced by it.
type recorder struct {
	w          http.ResponseWriter
	c          *Cache
	req        *http.Request // to the backend
	orig       *http.Request // of the client, with its conditions
	max        int64
	f          *flight
	stale      *entry
	base       http.Header // the headers of w before the backend's
	background bool        // a refresh: not counted

	status int
	policy policy
	mode   int // modeNone, modePass, modeBuffer, modeRevalidated or modeStaleError
	buf    []byte
}

const (
	modeNone = iota
	modePass
	modeBuffer
	modeRevalidated
	modeStaleError
)

func (rec *recorder) release() {
	if rec.f != nil {
		rec.f.release()
	}
}

func (rec *recorder) count(n *atomic.Int64) {
	if !rec.background {
		n.Add(1)
	}
}

func (rec *recorder) Header() http.Header { return rec.w.Header() }

func (rec *recorder) WriteHeader(code int) {
	if code < 200 {
		// Informational, such as 103 Early Hints.
		rec.w.WriteHeader(code)
		return
	}
	if rec.mode != modeNone {
		return
	}
	rec.status = code
	if rec.stale != nil {
		switch code {
		case http.StatusNotModified:
			rec.mode = modeRevalidated
			return
		case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if rec.c.now().Before(rec.stale.staleError) {
				rec.mode = modeStaleError
				return
			}
		}
	}
	if p, ok := storable(code, rec.w.Header(), rec.c.now(), credentialed(rec.req)); ok {
		rec.policy = p
		rec.mode = modeBuffer
		return
	}
	rec.pass()
}

// pass sends what has been held back and passes the rest on.
func (rec *recorder) pass() {
	rec.mode = modePass
	rec.release()
	rec.w.Header().Set(Header, "MISS")
	rec.w.WriteHeader(rec.status)
	if len(rec.buf) > 0 {
		rec.w.Write(rec.buf)
		rec.buf = nil
	}
}

func (rec *recorder) Write(b []byte) (int, error) {
	if rec.mode == modeNone {
		rec.WriteHeader(http.StatusOK)
	}
	switch rec.mode {
	case modePass:
		return rec.w.Write(b)
	case modeRevalidated, modeStaleError:
		return len(b), nil // replaced by the stale response
	}
	if int64(len(rec.buf)+len(b)) > rec.max {
		rec.pass()
		return rec.w.Write(b)
	}
	rec.buf = append(rec.buf, b...)
	return len(b), nil
}

// Flush passes on responses that are not stored, such as event streams.
func (rec *recorder) Flush() {
	if rec.mode == modePass {
		http.NewResponseController(rec.w).Flush()
	}
}

func (rec *recorder) Unwrap() http.ResponseWriter { return rec.w }

// restore removes the headers of the backend's response, which a stored
// response replaces.
func (rec *recorder) restore() {
	h := rec.w.Header()
	clear(h)
	maps.Copy(h, rec.base)
}

// finish stores and sends a response that was held back, or the stale
// response.
func (rec *recorder) finish(key string) {
	if rec.mode == modeNone {
		rec.WriteHeader(http.StatusOK)
	}
	switch rec.mode {
	case modePass:
		rec.count(&rec.c.misses)
		if rec.stale != nil {
			// Replaced by a response that is not stored, or an error.
			rec.c.removeEntry(rec.stale)
		}
	case modeStaleError:
		rec.count(&rec.c.stale)
		if rec.f != nil {
			rec.f.failed = true
		}
		rec.restore()
		rec.release()
		rec.c.write(rec.w, rec.orig, rec.stale, "STALE")
	case modeRevalidated:
		rec.revalidate(key)
	case modeBuffer:
		rec.count(&rec.c.misses)
		h := rec.w.Header()
		if cl := h.Get("Content-Length"); cl != "" && cl != strconv.Itoa(len(rec.buf)) {
			// Not the whole response: send what came, but do not store it.
			rec.pass()
			return
		}
		e := rec.c.newEntry(key, rec.req, rec.status, h.Clone(), rec.buf, rec.policy, nil)
		rec.c.store(e, rec.policy.vary)
		rec.release()
		rec.c.write(rec.w, rec.orig, e, "MISS")
	}
}

// notModifiedSkip are the headers of a 304 that do not update the stored
// response: they describe the empty body of the 304, or are set here.
var notModifiedSkip = []string{"Content-Length", "Content-Encoding", "Content-Range", "Transfer-Encoding", Header}

// revalidate updates the stale response with the headers of the backend's
// 304 (RFC 9111, section 4.3.4), stores it again if it may be, and sends
// it.
func (rec *recorder) revalidate(key string) {
	rec.count(&rec.c.revalidated)
	header := rec.stale.header.Clone()
	for k, v := range rec.w.Header() {
		if !slices.Contains(notModifiedSkip, k) {
			header[k] = slices.Clone(v)
		}
	}
	var e *entry
	if p, ok := storable(rec.stale.status, header, rec.c.now(), credentialed(rec.req)); ok {
		e = rec.c.newEntry(key, rec.req, rec.stale.status, header, rec.stale.body, p, rec.stale)
		rec.c.store(e, p.vary)
	} else {
		// No longer storable, e.g. now no-store: sent once, and removed.
		rec.c.removeEntry(rec.stale)
		copied := *rec.stale
		copied.header = header
		e = &copied
	}
	rec.restore()
	rec.release()
	rec.c.write(rec.w, rec.orig, e, "REVALIDATED")
}

func headerSize(h http.Header) int64 {
	var n int64
	for k, vs := range h {
		for _, v := range vs {
			n += int64(len(k) + len(v) + 4)
		}
	}
	return n
}

// ParseSize parses a size in bytes with an optional unit: B, KB, MB or GB,
// which are powers of 1024 like KiB, MiB and GiB. "256MB" is 268435456.
func ParseSize(s string) (int64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suffix string
		mult   int64
	}{{"KIB", 1 << 10}, {"MIB", 1 << 20}, {"GIB", 1 << 30}, {"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}, {"K", 1 << 10}, {"M", 1 << 20}, {"G", 1 << 30}, {"B", 1}} {
		if rest, ok := strings.CutSuffix(t, u.suffix); ok {
			t, mult = strings.TrimSpace(rest), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/mult {
		return 0, fmt.Errorf("invalid size %q: use a number of bytes or KB, MB, GB, e.g. 256MB", s)
	}
	return n * mult, nil
}
