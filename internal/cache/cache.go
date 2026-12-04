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
package cache

import (
	"container/list"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Header tells clients how a request was served: HIT (from the cache),
// MISS (fetched from the backend) or BYPASS (not cacheable, such as a
// POST, a Range request or a path that is not cached).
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
	// Logger is the operational log. Nil uses slog.Default().
	Logger *slog.Logger
}

// Cache is a shared HTTP cache. It is safe for concurrent use.
type Cache struct {
	maxSize, maxObject int64
	paths              []string
	logger             *slog.Logger
	now                func() time.Time // for tests

	mu       sync.Mutex
	lru      *list.List // of *entry, most recently used first
	keys     map[string]*variants
	size     int64
	inflight map[string]*flight

	hits, misses, bypasses, evictions atomic.Int64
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
	stored       time.Time
	expires      time.Time
	initialAge   time.Duration // the Age of the response when it was stored
	shared       bool          // public or s-maxage: may be served to requests with credentials
	size         int64
}

// flight is a fetch of a missing response that other requests wait for.
type flight struct {
	done chan struct{}
	once sync.Once
}

func (f *flight) release() { f.once.Do(func() { close(f.done) }) }

// New returns a Cache.
func New(cfg Config) (*Cache, error) {
	if cfg.MaxSize < 0 || cfg.MaxObjectSize < 0 {
		return nil, errors.New("cache: sizes must not be negative")
	}
	c := &Cache{
		maxSize:   cfg.MaxSize,
		maxObject: cfg.MaxObjectSize,
		logger:    cfg.Logger,
		now:       time.Now,
		lru:       list.New(),
		keys:      map[string]*variants{},
		inflight:  map[string]*flight{},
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
		if c.serveCached(w, r, key) {
			return
		}
		if r.Method == http.MethodHead {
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
			if c.serveCached(w, r, key) {
				return
			}
			c.fetch(w, r, key, next, nil)
			return
		}
		defer c.leave(key, f)
		c.fetch(w, r, key, next, f)
	})
}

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

// serveCached serves r from the cache and reports whether it did.
func (c *Cache) serveCached(w http.ResponseWriter, r *http.Request, key string) bool {
	e := c.lookup(key, r.Header)
	if e == nil {
		return false
	}
	if credentialed(r) && !e.shared {
		// The stored response was made without credentials and may not
		// be what this user should get.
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

// lookup returns the fresh response for a request with header h.
func (c *Cache) lookup(key string, h http.Header) *entry {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.keys[key]
	if v == nil {
		return nil
	}
	el := v.m[variantKey(v.vary, h)]
	if el == nil {
		return nil
	}
	e := el.Value.(*entry)
	if !now.Before(e.expires) {
		c.remove(el)
		return nil
	}
	c.lru.MoveToFront(el)
	return e
}

// fetch gets the response from next, passes it on and stores it if it may
// be. f, if not nil, is released as soon as it is known whether the
// response is stored, so that the requests waiting for it go on.
func (c *Cache) fetch(w http.ResponseWriter, r *http.Request, key string, next http.Handler, f *flight) {
	c.misses.Add(1)
	// The backend must send the whole response to store it; the
	// conditions are evaluated here.
	cond := r.Header
	if r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "" {
		r = r.Clone(r.Context())
		r.Header.Del("If-None-Match")
		r.Header.Del("If-Modified-Since")
	}
	rec := &recorder{w: w, c: c, req: r, max: c.maxObject, release: func() {}}
	if f != nil {
		rec.release = f.release
	}
	defer rec.release()
	next.ServeHTTP(rec, r)
	rec.finish(key, cond)
}

// write sends a stored response.
func (c *Cache) write(w http.ResponseWriter, r *http.Request, e *entry, status string) {
	h := w.Header()
	for k, v := range e.header {
		h[k] = slices.Clone(v)
	}
	age := e.initialAge + c.now().Sub(e.stored)
	h.Set("Age", strconv.FormatInt(int64(age/time.Second), 10))
	h.Set(Header, status)
	if e.status == http.StatusOK && notModified(r.Header, h) {
		writeNotModified(w)
		return
	}
	w.WriteHeader(e.status)
	if r.Method != http.MethodHead {
		w.Write(e.body)
	}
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
}

// storable returns how a response may be stored, and false if it may not.
// withCredentials is whether the request had credentials.
func storable(status int, h http.Header, now time.Time, withCredentials bool) (policy, bool) {
	var p policy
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
		c.keys[e.key] = v
	}
	if old := v.m[e.variant]; old != nil {
		c.remove(old)
	}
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
}

// Stats returns the counts since the start.
func (c *Cache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Stats{
		Entries:   c.lru.Len(),
		Size:      c.size,
		MaxSize:   c.maxSize,
		Hits:      c.hits.Load(),
		Misses:    c.misses.Load(),
		Bypasses:  c.bypasses.Load(),
		Evictions: c.evictions.Load(),
	}
}

// recorder passes a response on to the client, or, if it may be stored,
// holds it back until it is complete. A response that becomes larger than
// max is passed on from then on, and not stored.
type recorder struct {
	w       http.ResponseWriter
	c       *Cache
	req     *http.Request
	max     int64
	release func()

	status int
	policy policy
	mode   int // modeNone, modePass or modeBuffer
	buf    []byte
}

const (
	modeNone = iota
	modePass
	modeBuffer
)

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
	if rec.mode == modePass {
		return rec.w.Write(b)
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

// finish stores and sends a response that was held back. cond has the
// conditions of the client's request.
func (rec *recorder) finish(key string, cond http.Header) {
	if rec.mode == modeNone {
		rec.WriteHeader(http.StatusOK)
	}
	if rec.mode != modeBuffer {
		return
	}
	h := rec.w.Header()
	if cl := h.Get("Content-Length"); cl != "" && cl != strconv.Itoa(len(rec.buf)) {
		// Not the whole response: send what came, but do not store it.
		rec.pass()
		return
	}
	now := rec.c.now()
	header := h.Clone()
	header.Del(Header)
	header.Del("Age")
	e := &entry{
		key:        key,
		variant:    variantKey(rec.policy.vary, rec.req.Header),
		host:       strings.ToLower(rec.req.Host),
		path:       rec.req.URL.Path,
		status:     rec.status,
		header:     header,
		body:       rec.buf,
		stored:     now,
		expires:    now.Add(rec.policy.ttl - rec.policy.initialAge),
		initialAge: rec.policy.initialAge,
		shared:     rec.policy.shared,
	}
	e.size = int64(len(e.body)+len(key)+len(e.variant)) + headerSize(header) + entryOverhead
	rec.c.store(e, rec.policy.vary)
	rec.release()
	h.Set(Header, "MISS")

	if rec.status == http.StatusOK && notModified(cond, h) {
		writeNotModified(rec.w)
		return
	}
	rec.w.WriteHeader(rec.status)
	rec.w.Write(rec.buf)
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
