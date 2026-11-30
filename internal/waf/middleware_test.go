package waf

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmc-labo/prism-waf/internal/alert"
	"github.com/cmc-labo/prism-waf/internal/audit"
	"github.com/cmc-labo/prism-waf/internal/bot"
	"github.com/cmc-labo/prism-waf/internal/geo"
	"github.com/cmc-labo/prism-waf/internal/geo/geotest"
	"github.com/cmc-labo/prism-waf/internal/notify"
	"github.com/cmc-labo/prism-waf/internal/ratelimit"
)

func serveWithAudit(t *testing.T, cfg Config, r *http.Request) (*httptest.ResponseRecorder, []audit.Event) {
	t.Helper()
	var buf bytes.Buffer
	cfg.Audit = audit.New(&buf)
	if cfg.Inspector == nil {
		cfg.Inspector = mustInspector(t, 0)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	rec := httptest.NewRecorder()
	Middleware(next, cfg).ServeHTTP(rec, r)

	var events []audit.Event
	dec := json.NewDecoder(&buf)
	for dec.More() {
		var e audit.Event
		if err := dec.Decode(&e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	return rec, events
}

func TestAuditEventForBlockedRequest(t *testing.T) {
	tp, _ := ParseTrustedProxies("10.0.0.0/8")
	r := httptest.NewRequest("GET", "/items?id=1+UNION+SELECT+password+FROM+users", nil)
	r.RemoteAddr = "10.0.0.5:4321"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("User-Agent", "sqlmap/1.8")
	r.Header.Set("Cookie", "session=secret")
	r.Header.Set("Authorization", "Bearer secret")

	rec, events := serveWithAudit(t, Config{TrustedProxies: tp}, r)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	e := events[0]
	if !strings.Contains(rec.Body.String(), e.ID) {
		t.Errorf("response %q does not contain event ID %q", rec.Body.String(), e.ID)
	}
	if strings.Contains(rec.Body.String(), "SQLI") {
		t.Errorf("response discloses rule details: %q", rec.Body.String())
	}
	if e.ClientIP != "203.0.113.7" || e.RemoteAddr != "10.0.0.5:4321" {
		t.Errorf("client_ip = %q, remote_addr = %q", e.ClientIP, e.RemoteAddr)
	}
	if e.Action != "block" || e.Reason != "signature" || e.Time.IsZero() {
		t.Errorf("action = %q, reason = %q, time = %v", e.Action, e.Reason, e.Time)
	}
	if e.Rule == nil || e.Rule.ID != "SQLI-002" || e.Rule.Category != "sqli" {
		t.Errorf("rule = %+v", e.Rule)
	}
	if e.Match == nil || e.Match.Location != "query" || e.Match.Data != "union select" ||
		e.Match.Value != "id=1+UNION+SELECT+password+FROM+users" || e.Match.ValueTruncated {
		t.Errorf("match = %+v", e.Match)
	}
	if e.Request.Method != "GET" || e.Request.URI != "/items?id=1+UNION+SELECT+password+FROM+users" {
		t.Errorf("request = %+v", e.Request)
	}
	if e.Request.Headers["User-Agent"] != "sqlmap/1.8" {
		t.Errorf("User-Agent = %q", e.Request.Headers["User-Agent"])
	}
	for _, h := range []string{"Cookie", "Authorization"} {
		if e.Request.Headers[h] != "[REDACTED]" {
			t.Errorf("%s = %q, want [REDACTED]", h, e.Request.Headers[h])
		}
	}
}

func TestAuditEventKeepsSensitiveHeaderWhenItIsThePayload(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Cookie", "id=' OR '1'='1")
	r.Header.Set("Authorization", "Bearer secret")

	_, events := serveWithAudit(t, Config{}, r)

	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	e := events[0]
	if e.Match.Location != "header" || e.Match.Field != "Cookie" || e.Match.Value != "id=' OR '1'='1" {
		t.Errorf("match = %+v", e.Match)
	}
	if e.Request.Headers["Cookie"] != "id=' OR '1'='1" {
		t.Errorf("Cookie = %q, want the attack payload", e.Request.Headers["Cookie"])
	}
	if e.Request.Headers["Authorization"] != "[REDACTED]" {
		t.Errorf("Authorization = %q, want [REDACTED]", e.Request.Headers["Authorization"])
	}
}

func TestAuditEventForJSONField(t *testing.T) {
	r := httptest.NewRequest("POST", "/login", strings.NewReader(`{"user":{"name":"admin' OR '1'='1","pw":"x"}}`))
	r.Header.Set("Content-Type", "application/json")

	rec, events := serveWithAudit(t, Config{}, r)

	if rec.Code != http.StatusForbidden || len(events) != 1 {
		t.Fatalf("status %d, %d events", rec.Code, len(events))
	}
	if m := events[0].Match; m.Location != "body" || m.Field != "$.user.name" || m.Value != "admin' OR '1'='1" {
		t.Errorf("match = %+v", m)
	}
}

func TestAuditEventBase64AndTruncation(t *testing.T) {
	payload := strings.Repeat("a", 10000) + ` PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==`
	r := httptest.NewRequest("POST", "/api", strings.NewReader(payload))

	_, events := serveWithAudit(t, Config{}, r)

	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	m := events[0].Match
	if m.Location != "body" || !m.Base64 || m.Data != "<script" {
		t.Errorf("match = %+v", m)
	}
	if !m.ValueTruncated || len(m.Value) != maxLoggedValue || m.ValueLength != len(payload) {
		t.Errorf("value_truncated = %v, len(value) = %d, value_length = %d", m.ValueTruncated, len(m.Value), m.ValueLength)
	}
}

func TestAuditEventForBodyTooLarge(t *testing.T) {
	r := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", 100)))

	rec, events := serveWithAudit(t, Config{Inspector: mustInspector(t, 10)}, r)

	if rec.Code != http.StatusRequestEntityTooLarge || len(events) != 1 {
		t.Fatalf("status = %d, events = %d", rec.Code, len(events))
	}
	e := events[0]
	if e.Reason != "body_too_large" || e.Rule != nil || e.Match != nil || e.Request.ContentLength != 100 {
		t.Errorf("event = %+v", e)
	}
}

func TestNoAuditEventForCleanRequest(t *testing.T) {
	rec, events := serveWithAudit(t, Config{}, httptest.NewRequest("GET", "/products?id=42", nil))
	if rec.Code != http.StatusOK || len(events) != 0 {
		t.Errorf("status = %d, events = %d", rec.Code, len(events))
	}
}

func TestDetectModeForwardsAndLogs(t *testing.T) {
	big := strings.Repeat("a", 100) + " <script>"
	tests := []struct {
		name       string
		req        func() *http.Request
		wantReason string
		wantBody   string
	}{
		{
			name:       "attack in query",
			req:        func() *http.Request { return httptest.NewRequest("GET", "/?q=<script>", nil) },
			wantReason: "signature",
		},
		{
			name: "attack in body",
			req: func() *http.Request {
				return httptest.NewRequest("POST", "/", strings.NewReader("id=1' OR '1'='1"))
			},
			wantReason: "signature",
			wantBody:   "id=1' OR '1'='1",
		},
		{
			name:       "body too large with Content-Length",
			req:        func() *http.Request { return httptest.NewRequest("POST", "/", strings.NewReader(big)) },
			wantReason: "body_too_large",
			wantBody:   big,
		},
		{
			name: "body too large without Content-Length",
			req: func() *http.Request {
				r := httptest.NewRequest("POST", "/", strings.NewReader(big))
				r.ContentLength = -1 // chunked: the limit is only noticed while reading
				return r
			},
			wantReason: "body_too_large",
			wantBody:   big,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			var reached bool
			var gotBody string
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				b, _ := io.ReadAll(r.Body)
				gotBody = string(b)
				w.WriteHeader(http.StatusTeapot)
			})
			h := Middleware(next, Config{
				Inspector: mustInspector(t, 64),
				Mode:      ModeDetect,
				Audit:     audit.New(&buf),
			})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, tc.req())

			if !reached || rec.Code != http.StatusTeapot {
				t.Fatalf("request not forwarded: reached = %v, status = %d", reached, rec.Code)
			}
			if gotBody != tc.wantBody {
				t.Errorf("backend body = %q, want %q", gotBody, tc.wantBody)
			}
			var e audit.Event
			if err := json.Unmarshal(buf.Bytes(), &e); err != nil {
				t.Fatalf("audit event: %v (%q)", err, buf.String())
			}
			if e.Action != "detect" || e.Reason != tc.wantReason {
				t.Errorf("action = %q, reason = %q; want detect, %s", e.Action, e.Reason, tc.wantReason)
			}
		})
	}
}

func TestBlockModeIsDefault(t *testing.T) {
	rec, events := serveWithAudit(t, Config{}, httptest.NewRequest("GET", "/?q=<script>", nil))
	if rec.Code != http.StatusForbidden || len(events) != 1 || events[0].Action != "block" {
		t.Errorf("status = %d, events = %+v", rec.Code, events)
	}
}

func TestParseMode(t *testing.T) {
	for _, s := range []string{"block", "detect"} {
		if m, err := ParseMode(s); err != nil || string(m) != s {
			t.Errorf("ParseMode(%q) = %q, %v", s, m, err)
		}
	}
	for _, s := range []string{"", "Block", "off", "monitor"} {
		if _, err := ParseMode(s); err == nil {
			t.Errorf("ParseMode(%q) succeeded, want error", s)
		}
	}
}

func TestRateLimit(t *testing.T) {
	for _, mode := range []Mode{ModeBlock, ModeDetect} {
		t.Run(string(mode), func(t *testing.T) {
			rule, _ := ratelimit.ParseRule("POST /login=2/1m")
			limiter, err := ratelimit.New(ratelimit.Config{Rules: []ratelimit.Rule{rule}})
			if err != nil {
				t.Fatal(err)
			}
			tp, _ := ParseTrustedProxies("10.0.0.0/8")
			alerts := &alertRecorder{}
			monitor, err := alert.New(alert.Config{Client: alert.Threshold{Count: 3, Window: time.Minute}, Notifier: alerts, Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			forwarded := 0
			h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forwarded++ }), Config{
				Inspector:       mustInspector(t, 0),
				RateLimiter:     limiter,
				RateLimitAlerts: monitor,
				Mode:            mode,
				Audit:           audit.New(&buf),
				TrustedProxies:  tp,
			})
			login := func(client string) *httptest.ResponseRecorder {
				r := httptest.NewRequest("POST", "/login", strings.NewReader("user=a&password=b"))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Cookie", "session=secret")
				r.RemoteAddr = "10.0.0.5:4321"
				r.Header.Set("X-Forwarded-For", client)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				return rec
			}
			var recs []*httptest.ResponseRecorder
			for range 5 {
				recs = append(recs, login("203.0.113.7"))
			}
			// Clients behind the trusted proxy are counted separately.
			if rec := login("203.0.113.8"); rec.Code != http.StatusOK {
				t.Errorf("other client: status %d", rec.Code)
			}

			var events []audit.Event
			dec := json.NewDecoder(&buf)
			for dec.More() {
				var e audit.Event
				if err := dec.Decode(&e); err != nil {
					t.Fatal(err)
				}
				events = append(events, e)
			}
			if len(events) != 1 {
				t.Fatalf("got %d events, want 1 for the excess", len(events))
			}
			e := events[0]
			if e.Reason != "rate_limit" || e.Action != map[Mode]string{ModeBlock: "block", ModeDetect: "detect"}[mode] ||
				e.ClientIP != "203.0.113.7" || e.Request.Headers["Cookie"] != "[REDACTED]" {
				t.Errorf("event = %+v", e)
			}
			if e.RateLimit == nil || e.RateLimit.Rule != "POST /login=2/1m" || e.RateLimit.Client != "203.0.113.7/32" ||
				e.RateLimit.RetryAfter != 30 {
				t.Errorf("rate_limit = %+v", e.RateLimit)
			}
			// All three requests over the limit count towards alerts, also
			// in detect mode.
			if len(alerts.events) != 1 || alerts.events[0].Client != "203.0.113.7" || alerts.events[0].Count != 3 ||
				alerts.events[0].TopRules[0].Name != "POST /login=2/1m" {
				t.Errorf("alerts %+v", alerts.events)
			}

			if mode == ModeDetect {
				if forwarded != 6 {
					t.Errorf("forwarded %d requests, want 6", forwarded)
				}
				return
			}
			if forwarded != 3 {
				t.Errorf("forwarded %d requests, want 3", forwarded)
			}
			for i, rec := range recs[2:] {
				if rec.Code != http.StatusTooManyRequests {
					t.Errorf("request %d: status %d, want 429", i+3, rec.Code)
				}
				if ra := rec.Header().Get("Retry-After"); ra != "30" {
					t.Errorf("request %d: Retry-After = %q", i+3, ra)
				}
				if !strings.Contains(rec.Body.String(), "Event ID: "+e.ID) {
					t.Errorf("request %d: body %q lacks event ID %s", i+3, rec.Body.String(), e.ID)
				}
			}
		})
	}
}

func TestRateLimitBeforeInspection(t *testing.T) {
	limit, window, _ := ratelimit.ParseRate("1/1m")
	limiter, _ := ratelimit.New(ratelimit.Config{Rules: []ratelimit.Rule{{Limit: limit, Window: window}}})
	cfg := Config{RateLimiter: limiter}
	// Attacks count towards the limit too.
	attack := httptest.NewRequest("GET", "/items?id=1+UNION+SELECT+password+FROM+users", nil)
	if rec, _ := serveWithAudit(t, cfg, attack); rec.Code != http.StatusForbidden {
		t.Fatalf("attack: status %d", rec.Code)
	}
	attack = httptest.NewRequest("GET", "/items?id=1+UNION+SELECT+password+FROM+users", nil)
	rec, events := serveWithAudit(t, cfg, attack)
	if rec.Code != http.StatusTooManyRequests || len(events) != 1 || events[0].Reason != "rate_limit" {
		t.Errorf("status %d, events %+v", rec.Code, events)
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	for d, want := range map[time.Duration]int{
		time.Millisecond: 1, time.Second: 1, 1001 * time.Millisecond: 2, 12 * time.Second: 12, 0: 1,
	} {
		if got := retryAfterSeconds(d); got != want {
			t.Errorf("retryAfterSeconds(%v) = %d, want %d", d, got, want)
		}
	}
}

func TestBotProtection(t *testing.T) {
	const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
	for _, mode := range []Mode{ModeBlock, ModeDetect} {
		t.Run(string(mode), func(t *testing.T) {
			guard, err := bot.New(bot.Config{Difficulty: 4, BlockScore: 80})
			if err != nil {
				t.Fatal(err)
			}
			tp, _ := ParseTrustedProxies("10.0.0.0/8")
			alerts := &alertRecorder{}
			monitor, err := alert.New(alert.Config{Kind: alert.KindBot, Requests: alert.Threshold{Count: 3, Window: time.Minute}, Notifier: alerts, Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			var scores, categories []string
			h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				scores = append(scores, r.Header.Get(bot.ScoreHeader))
				categories = append(categories, r.Header.Get(bot.CategoryHeader)+"/"+r.Header.Get(bot.VerifiedHeader))
			}), Config{
				Inspector:      mustInspector(t, 0),
				Bot:            guard,
				BotAlerts:      monitor,
				Mode:           mode,
				Audit:          audit.New(&buf),
				TrustedProxies: tp,
			})
			serve := func(r *http.Request) *httptest.ResponseRecorder {
				r.RemoteAddr = "10.0.0.5:4321"
				r.Header.Set("X-Forwarded-For", "203.0.113.7")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				return rec
			}
			get := func(target, ua string, extra ...string) *httptest.ResponseRecorder {
				r := httptest.NewRequest("GET", target, nil)
				r.Header.Set("User-Agent", ua)
				for i := 0; i+1 < len(extra); i += 2 {
					r.Header.Set(extra[i], extra[i+1])
				}
				return serve(r)
			}
			browser := []string{"Accept", "text/html", "Accept-Language", "ja", "Accept-Encoding", "gzip"}

			// A browser passes, and a score sent by the client is replaced.
			if rec := get("/", chromeUA, append(browser, bot.ScoreHeader, "99", bot.VerifiedHeader, "true")...); rec.Code != http.StatusOK {
				t.Errorf("browser: %d", rec.Code)
			}
			// curl is challenged, twice, with one audit event.
			first := get("/page?id=1", "curl/8.5.0", bot.ScoreHeader, "0")
			get("/page?id=2", "curl/8.5.0")
			// Only a browser User-Agent without its headers: blocked.
			blocked := get("/", chromeUA)

			events := decodeEvents(t, &buf)
			if len(events) != 2 {
				t.Fatalf("got %d events, want 2: %+v", len(events), events)
			}
			// Every challenged or blocked request counts towards the bot
			// alerts, also the second challenge without an audit event,
			// and also in ModeDetect; the browser does not.
			if len(alerts.events) != 1 || alerts.events[0].Event != alert.EventBotRequests || alerts.events[0].Count != 3 ||
				fmt.Sprint(alerts.events[0].TopRules) != "[{challenge: automation 2} {block: browser 1}]" {
				t.Errorf("bot alerts = %+v", alerts.events)
			}
			action := func(a string) string { return map[Mode]string{ModeBlock: a, ModeDetect: "detect"}[mode] }
			c, b := events[0], events[1]
			if c.Reason != "bot" || c.Action != action("challenge") || c.ClientIP != "203.0.113.7" || c.Bot == nil ||
				c.Bot.Score != 60 || strings.Join(c.Bot.Signals, ",") != "automation_tool" || c.Bot.Client != "203.0.113.7/32" ||
				c.Bot.Category != "automation" || c.Bot.Challenge != "pow" {
				t.Errorf("challenge event = %+v %+v", c, c.Bot)
			}
			if b.Reason != "bot" || b.Action != action("block") || b.Bot == nil || b.Bot.Score != 80 || b.Bot.Category != "browser" || b.Bot.Challenge != "" {
				t.Errorf("block event = %+v %+v", b, b.Bot)
			}

			if mode == ModeDetect {
				if strings.Join(scores, ",") != "0,60,60,80" ||
					strings.Join(categories, ",") != "browser/false,automation/false,automation/false,browser/false" {
					t.Errorf("at the backend: %q %q", scores, categories)
				}
				return
			}
			if strings.Join(scores, ",") != "0" {
				t.Errorf("scores at the backend: %q", scores)
			}
			if first.Code != http.StatusForbidden || !strings.Contains(first.Body.String(), "Checking your browser") ||
				!strings.Contains(first.Body.String(), "Event ID: "+c.ID) {
				t.Errorf("challenge: %d\n%s", first.Code, first.Body)
			}
			if blocked.Code != http.StatusForbidden || !strings.Contains(blocked.Body.String(), "Event ID: "+b.ID) {
				t.Errorf("block: %d %q", blocked.Code, blocked.Body)
			}

			// Solve the challenge like the browser. The solution is not
			// forwarded to the backend.
			token := regexp.MustCompile(`name="c" value="([^"]+)"`).FindStringSubmatch(first.Body.String())
			if token == nil {
				t.Fatalf("no challenge in\n%s", first.Body)
			}
			form := url.Values{"c": {token[1]}, "n": {solvePoW(token[1])}, "r": {"/page?id=1"}}
			r := httptest.NewRequest("POST", bot.VerifyPath, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("User-Agent", "curl/8.5.0")
			rec := serve(r)
			cookies := rec.Result().Cookies()
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/page?id=1" || len(cookies) != 1 || len(scores) != 1 {
				t.Fatalf("verify: %d %v", rec.Code, rec.Header())
			}
			if rec := get("/page?id=1", "curl/8.5.0", "Cookie", cookies[0].Name+"="+cookies[0].Value); rec.Code != http.StatusOK {
				t.Errorf("with clearance: %d", rec.Code)
			}
			if strings.Join(scores, ",") != "0,60" {
				t.Errorf("scores at the backend: %q", scores)
			}
		})
	}
}

func TestBotProtectionBeforeInspection(t *testing.T) {
	guard, _ := bot.New(bot.Config{})
	h := Middleware(http.NotFoundHandler(), Config{Inspector: mustInspector(t, 0), Bot: guard})
	r := httptest.NewRequest("GET", "/?q=1'%20OR%201=1--", nil)
	r.Header.Set("User-Agent", "sqlmap/1.8")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if !strings.Contains(rec.Body.String(), "Checking your browser") {
		t.Errorf("got %d %q, want the challenge", rec.Code, rec.Body)
	}
}

func decodeEvents(t *testing.T, buf *bytes.Buffer) []audit.Event {
	t.Helper()
	var events []audit.Event
	dec := json.NewDecoder(buf)
	for dec.More() {
		var e audit.Event
		if err := dec.Decode(&e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	return events
}

// solvePoW finds the nonce for a challenge token "issued.difficulty.seed.mac".
func solvePoW(token string) string {
	f := strings.Split(token, ".")
	d, _ := strconv.Atoi(f[1])
	for n := 0; ; n++ {
		h := sha256.Sum256([]byte(f[2] + strconv.Itoa(n)))
		if bits.LeadingZeros32(uint32(h[0])<<24|uint32(h[1])<<16|uint32(h[2])<<8|uint32(h[3])) >= d {
			return strconv.Itoa(n)
		}
	}
}

func geoFilter(t testing.TB, cfg geo.Config) *geo.Filter {
	t.Helper()
	path := filepath.Join(t.TempDir(), "country.mmdb")
	db := geotest.DB{Networks: map[string]any{
		"8.8.8.0/24":      "US",
		"203.0.113.0/24":  "JP",
		"198.51.100.0/24": "CN",
		"2001:db8:2::/48": "CN",
	}}
	if err := db.Write(path); err != nil {
		t.Fatal(err)
	}
	var err error
	if cfg.DB, err = geo.OpenDB(path, nil); err != nil {
		t.Fatal(err)
	}
	f, err := geo.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestGeo(t *testing.T) {
	for _, mode := range []Mode{ModeBlock, ModeDetect} {
		t.Run(string(mode), func(t *testing.T) {
			tp, _ := ParseTrustedProxies("10.0.0.0/8")
			var buf bytes.Buffer
			var countries []string
			h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				countries = append(countries, strings.Join(r.Header.Values(geo.CountryHeader), ","))
			}), Config{
				Inspector:      mustInspector(t, 0),
				Geo:            geoFilter(t, geo.Config{Allow: []string{"JP", "US"}}),
				Mode:           mode,
				Audit:          audit.New(&buf),
				TrustedProxies: tp,
			})
			get := func(client string) *httptest.ResponseRecorder {
				r := httptest.NewRequest("GET", "/", nil)
				r.RemoteAddr = "10.0.0.5:4321"
				r.Header.Set("X-Forwarded-For", client)
				// Clients cannot choose their country.
				r.Header.Set(geo.CountryHeader, "JP")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				return rec
			}
			for _, client := range []string{"203.0.113.7", "8.8.8.8", "192.168.1.10"} {
				if rec := get(client); rec.Code != http.StatusOK {
					t.Errorf("%s: status %d", client, rec.Code)
				}
			}
			blocked := []*httptest.ResponseRecorder{get("198.51.100.7"), get("198.51.100.7"), get("2001:db8:2::1"), get("9.9.9.9")}

			events := decodeEvents(t, &buf)
			if len(events) != 3 {
				t.Fatalf("got %d events, want one per client", len(events))
			}
			action := map[Mode]string{ModeBlock: "block", ModeDetect: "detect"}[mode]
			for i, want := range []struct{ client, country, key string }{
				{"198.51.100.7", "CN", "198.51.100.7/32"},
				{"2001:db8:2::1", "CN", "2001:db8:2::/64"},
				{"9.9.9.9", "XX", "9.9.9.9/32"},
			} {
				e := events[i]
				if e.Reason != "geo" || e.Action != action || e.ClientIP != want.client || e.Country != want.country ||
					e.Geo == nil || e.Geo.List != "allow" || e.Geo.Client != want.key {
					t.Errorf("event %d = %+v, geo %+v", i, e, e.Geo)
				}
			}

			if mode == ModeDetect {
				if got := strings.Join(countries, " "); got != "JP US  CN CN CN XX" {
					t.Errorf("countries passed on: %q", got)
				}
				return
			}
			if got := strings.Join(countries, " "); got != "JP US " {
				t.Errorf("countries passed on: %q", got)
			}
			for i, rec := range blocked {
				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Event ID: ") {
					t.Errorf("blocked %d: status %d, body %q", i, rec.Code, rec.Body)
				}
			}
			if !strings.Contains(blocked[1].Body.String(), events[0].ID) {
				t.Errorf("the second request has another event ID: %q", blocked[1].Body)
			}
		})
	}
}

func TestGeoBeforeRateLimit(t *testing.T) {
	limit, window, _ := ratelimit.ParseRate("1/1m")
	limiter, _ := ratelimit.New(ratelimit.Config{Rules: []ratelimit.Rule{{Limit: limit, Window: window}}})
	tp, _ := ParseTrustedProxies("10.0.0.0/8")
	cfg := Config{Geo: geoFilter(t, geo.Config{Block: []string{"CN"}}), RateLimiter: limiter, TrustedProxies: tp}
	get := func(client, target string) (*httptest.ResponseRecorder, []audit.Event) {
		r := httptest.NewRequest("GET", target, nil)
		r.RemoteAddr = "10.0.0.5:4321"
		r.Header.Set("X-Forwarded-For", client)
		return serveWithAudit(t, cfg, r)
	}
	// Blocked countries do not use up the allowance of their address.
	for range 3 {
		if rec, events := get("198.51.100.7", "/"); rec.Code != http.StatusForbidden || len(events) > 1 || len(events) == 1 && events[0].Reason != "geo" {
			t.Fatalf("status %d, events %+v", rec.Code, events)
		}
	}
	// Other events carry the country.
	get("203.0.113.7", "/")
	rec, events := get("203.0.113.7", "/")
	if rec.Code != http.StatusTooManyRequests || len(events) != 1 || events[0].Country != "JP" {
		t.Errorf("status %d, events %+v", rec.Code, events)
	}
	rec, events = get("8.8.8.8", "/items?id=1+UNION+SELECT+password+FROM+users")
	if rec.Code != http.StatusForbidden || len(events) != 1 || events[0].Reason != "signature" || events[0].Country != "US" {
		t.Errorf("status %d, events %+v", rec.Code, events)
	}
	// Without a database, a client's header is not taken as its country.
	r := httptest.NewRequest("GET", "/items?id=1+UNION+SELECT+password+FROM+users", nil)
	r.Header.Set(geo.CountryHeader, "JP")
	if _, events := serveWithAudit(t, Config{}, r); len(events) != 1 || events[0].Country != "" {
		t.Errorf("events %+v", events)
	}
}

// alertRecorder records rate limit alerts.
type alertRecorder struct{ events []notify.Event }

func (r *alertRecorder) Notify(e notify.Event) { r.events = append(r.events, e) }
