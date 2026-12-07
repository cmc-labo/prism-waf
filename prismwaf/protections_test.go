package prismwaf_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/cmc-labo/prism-waf/internal/geo/geotest"
	"github.com/cmc-labo/prism-waf/prismwaf"
)

// headersApp answers with the X-Prismwaf-* headers it received.
var headersApp = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "country=%q score=%q category=%q verified=%q",
		r.Header.Get(prismwaf.HeaderCountry), r.Header.Get(prismwaf.HeaderBotScore),
		r.Header.Get(prismwaf.HeaderBotCategory), r.Header.Get(prismwaf.HeaderBotVerified))
})

// browser are the headers of a browser, which get a low bot score.
var browser = map[string]string{
	"User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Accept":          "text/html,application/xhtml+xml,*/*;q=0.8",
	"Accept-Language": "ja,en-US;q=0.9",
	"Accept-Encoding": "gzip, deflate, br",
}

// curl are the headers of curl, which gets challenged.
var curl = map[string]string{"User-Agent": "curl/8.5.0", "Accept": "*/*"}

func geoDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "country.mmdb")
	db := geotest.DB{Networks: map[string]any{"8.8.8.0/24": "US", "198.51.100.0/24": "US", "203.0.113.0/24": "JP"}}
	if err := db.Write(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func get(h http.Handler, target, remoteAddr string, headers map[string]string, extra ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.RemoteAddr = remoteAddr
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		r.Header.Add(extra[i], extra[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestGeo(t *testing.T) {
	var log bytes.Buffer
	w, err := prismwaf.New(prismwaf.Options{
		Geo:            &prismwaf.GeoOptions{DB: geoDB(t), Allow: []string{"jp"}},
		TrustedProxies: []string{"192.0.2.1"},
		AuditLog:       &log,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := w.Middleware(headersApp)

	tests := []struct {
		name, remote, xff string
		code              int
		body              string
	}{
		{"allowed country, forged header replaced", "203.0.113.5:1", "", 200, `country="JP"`},
		{"other country", "198.51.100.5:1", "", 403, "Forbidden"},
		{"private address, forged header removed", "10.0.0.1:1", "", 200, `country=""`},
		{"behind a trusted proxy", "192.0.2.1:1", "203.0.113.9", 200, `country="JP"`},
		{"other country behind a trusted proxy", "192.0.2.1:1", "198.51.100.9", 403, "Forbidden"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			extra := []string{"X-Prismwaf-Country", "JP", "X_Prismwaf_Country", "JP"}
			if tt.xff != "" {
				extra = append(extra, "X-Forwarded-For", tt.xff)
			}
			rec := get(h, "/", tt.remote, browser, extra...)
			if rec.Code != tt.code || !strings.Contains(rec.Body.String(), tt.body) {
				t.Errorf("got %d %q, want %d with %q", rec.Code, rec.Body, tt.code, tt.body)
			}
		})
	}
	ev := events(t, &log)
	if len(ev) != 2 || ev[0]["reason"] != "geo" || ev[0]["action"] != "block" {
		t.Errorf("audit events: %+v", ev)
	}
}

// TestGeoLookupOnly checks that without Allow or Block, every country
// passes with its code.
func TestGeoLookupOnly(t *testing.T) {
	w, err := prismwaf.New(prismwaf.Options{Geo: &prismwaf.GeoOptions{DB: geoDB(t)}, AuditLog: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	h := w.Middleware(headersApp)
	for addr, want := range map[string]string{"198.51.100.5:1": "US", "203.0.113.5:1": "JP", "1.1.1.1:1": "XX"} {
		if rec := get(h, "/", addr, browser); rec.Code != 200 || !strings.Contains(rec.Body.String(), `country="`+want+`"`) {
			t.Errorf("%s: %d %q, want %s", addr, rec.Code, rec.Body, want)
		}
	}
}

var inputRe = regexp.MustCompile(`<input[^>]*name="([a-z]+)"[^>]*value="([^"]*)"`)

// solve finds the nonce of a proof-of-work token "issued.difficulty.seed.mac".
func solve(t *testing.T, token string) string {
	t.Helper()
	f := strings.Split(token, ".")
	if len(f) != 4 {
		t.Fatalf("invalid challenge token %q", token)
	}
	d, _ := strconv.Atoi(f[1])
	for n := 0; ; n++ {
		h := sha256.Sum256([]byte(f[2] + strconv.Itoa(n)))
		if bits.LeadingZeros32(uint32(h[0])<<24|uint32(h[1])<<16|uint32(h[2])<<8|uint32(h[3])) >= d {
			return strconv.Itoa(n)
		}
	}
}

func TestBot(t *testing.T) {
	var log bytes.Buffer
	w, err := prismwaf.New(prismwaf.Options{
		Bot:      &prismwaf.BotOptions{Difficulty: 4, DisableVerify: true},
		AuditLog: &log,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := w.Middleware(headersApp)
	const addr = "198.51.100.7:1234"

	t.Run("browser passes with its score", func(t *testing.T) {
		rec := get(h, "/", addr, browser, "X-Prismwaf-Bot-Verified", "true", "X-Prismwaf-Bot-Score", "0")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `category="browser" verified="false"`) ||
			strings.Contains(rec.Body.String(), `score=""`) {
			t.Errorf("got %d %q", rec.Code, rec.Body)
		}
	})
	t.Run("exempt path", func(t *testing.T) {
		if rec := get(h, "/robots.txt", addr, curl); rec.Code != 200 || !strings.Contains(rec.Body.String(), `category="automation"`) {
			t.Errorf("got %d %q", rec.Code, rec.Body)
		}
	})
	t.Run("curl is challenged, and passes after solving it", func(t *testing.T) {
		rec := get(h, "/page?a=1", addr, curl)
		if rec.Code != 403 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("not a challenge: %d %q", rec.Code, rec.Body)
		}
		fields := map[string]string{}
		for _, m := range inputRe.FindAllStringSubmatch(rec.Body.String(), -1) {
			fields[m[1]] = strings.ReplaceAll(m[2], "&amp;", "&")
		}
		form := url.Values{"c": {fields["c"]}, "r": {fields["r"]}, "n": {solve(t, fields["c"])}}
		r := httptest.NewRequest("POST", "/.prismwaf/challenge", strings.NewReader(form.Encode()))
		r.RemoteAddr = addr
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("User-Agent", curl["User-Agent"])
		res := httptest.NewRecorder()
		h.ServeHTTP(res, r)
		if res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/page?a=1" {
			t.Fatalf("solution: %d %q %q", res.Code, res.Header().Get("Location"), res.Body)
		}
		cookie := res.Result().Cookies()[0]
		rec = get(h, "/page?a=1", addr, curl, "Cookie", cookie.Name+"="+cookie.Value)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `category="automation"`) {
			t.Errorf("with the cookie: %d %q", rec.Code, rec.Body)
		}
	})
	if ev := events(t, &log); len(ev) != 1 || ev[0]["reason"] != "bot" || ev[0]["action"] != "challenge" {
		t.Errorf("audit events: %+v", ev)
	}
}

// TestBotDetect checks that in ModeDetect, likely bots pass with their
// score and are logged.
func TestBotDetect(t *testing.T) {
	var log bytes.Buffer
	w, err := prismwaf.New(prismwaf.Options{
		Mode:     prismwaf.ModeDetect,
		Bot:      &prismwaf.BotOptions{DisableVerify: true},
		AuditLog: &log,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := get(w.Middleware(headersApp), "/", "198.51.100.7:1", curl)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `category="automation"`) {
		t.Errorf("got %d %q", rec.Code, rec.Body)
	}
	if ev := events(t, &log); len(ev) != 1 || ev[0]["reason"] != "bot" || ev[0]["action"] != "detect" {
		t.Errorf("audit events: %+v", ev)
	}
}

func TestProtectionOptionErrors(t *testing.T) {
	db := geoDB(t)
	tests := map[string]prismwaf.Options{
		"geo without database":      {Geo: &prismwaf.GeoOptions{}},
		"missing database":          {Geo: &prismwaf.GeoOptions{DB: filepath.Join(t.TempDir(), "missing.mmdb")}},
		"invalid country":           {Geo: &prismwaf.GeoOptions{DB: db, Allow: []string{"Japan"}}},
		"allow and block":           {Geo: &prismwaf.GeoOptions{DB: db, Allow: []string{"JP"}, Block: []string{"US"}}},
		"invalid geo exemption":     {Geo: &prismwaf.GeoOptions{DB: db, Exempt: []string{"nope"}}},
		"challenge score":           {Bot: &prismwaf.BotOptions{ChallengeScore: 101}},
		"difficulty":                {Bot: &prismwaf.BotOptions{Difficulty: 31}},
		"short secret":              {Bot: &prismwaf.BotOptions{Secret: []byte("short")}},
		"unknown category":          {Bot: &prismwaf.BotOptions{BlockCategories: []string{"robots"}}},
		"invalid bot exemption":     {Bot: &prismwaf.BotOptions{Exempt: []string{"nope"}}},
		"clearance under 1 minute":  {Bot: &prismwaf.BotOptions{ClearanceTTL: 1}},
		"category allowed, blocked": {Bot: &prismwaf.BotOptions{AllowCategories: []string{"social"}, BlockCategories: []string{"social"}}},
	}
	for name, opts := range tests {
		opts.AuditLog = io.Discard
		if _, err := prismwaf.New(opts); err == nil {
			t.Errorf("%s: no error", name)
		} else if !strings.HasPrefix(err.Error(), "prismwaf: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestBotVerify checks that a client that claims to be Googlebot is checked
// with DNS unless DisableVerify is set. 127.0.0.1 resolves to localhost from
// /etc/hosts, without a DNS server, so the check fails and adds points.
func TestBotVerify(t *testing.T) {
	googlebot := map[string]string{"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}
	score := func(disable bool) int {
		w, err := prismwaf.New(prismwaf.Options{
			Mode:     prismwaf.ModeDetect,
			Bot:      &prismwaf.BotOptions{DisableVerify: disable},
			AuditLog: io.Discard,
		})
		if err != nil {
			t.Fatal(err)
		}
		app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, r.Header.Get(prismwaf.HeaderBotScore))
		})
		rec := get(w.Middleware(app), "/", "127.0.0.1:1", googlebot)
		n, err := strconv.Atoi(rec.Body.String())
		if err != nil {
			t.Fatalf("score %q", rec.Body)
		}
		return n
	}
	if off, on := score(true), score(false); on <= off {
		t.Errorf("score %d with verification, %d without: the fake Googlebot was not detected", on, off)
	}
}
