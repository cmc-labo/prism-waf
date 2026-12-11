package ddos

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseJail(t *testing.T) {
	for in, want := range map[string]string{
		"attacks:signature,crs=5/10m for 1h":    "attacks:crs,signature=5/10m for 1h",
		" Scan : API , api,bot = 20/1m ":        "scan:api,bot=20/1m for 10m",
		"all=100/1m":                            "all=100/1m for 10m",
		"slow:slow_request=3/1h for 24h":        "slow:slow_request=3/1h for 24h",
		"x_1:geo,rate_limit=1/1s for 90s":       "x_1:geo,rate_limit=1/1s for 1m30s",
		"limits:failure_limit,enumeration=3/1h": "limits:enumeration,failure_limit=3/1h for 10m",
	} {
		j, err := ParseJail(in, 10*time.Minute)
		if err != nil {
			t.Errorf("ParseJail(%q): %v", in, err)
			continue
		}
		if j.String() != want {
			t.Errorf("ParseJail(%q) = %q, want %q", in, j.String(), want)
		}
		if again, err := ParseJail(j.String(), time.Hour); err != nil || again.String() != want {
			t.Errorf("ParseJail(%q) = %q, %v", j.String(), again.String(), err)
		}
	}
	for _, in := range []string{"attacks", "attacks:sql=5/1m", "=5/1m", "Bad Name=5/1m", "manual=5/1m", "a=5", "a=0/1m",
		"a=5/1m for", "a=5/1m for -1h", "a=5/1m for 0s", "a=5/1m for 100000h", "a:=5/1m", strings.Repeat("a", 33) + "=1/1m"} {
		if _, err := ParseJail(in, 10*time.Minute); err == nil {
			t.Errorf("ParseJail(%q) succeeded", in)
		}
	}
	if _, err := ParseJail("a=5/1m", 0); err == nil {
		t.Error("a jail without a duration and no default")
	}
}

func newTestBans(t *testing.T, cfg BanConfig) (*Bans, *time.Time) {
	t.Helper()
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	b, err := NewBans(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	b.now = func() time.Time { return now }
	return b, &now
}

func mustJail(t *testing.T, s string) Jail {
	t.Helper()
	j, err := ParseJail(s, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestJails(t *testing.T) {
	b, _ := newTestBans(t, BanConfig{Jails: []Jail{
		{Name: DefaultJail, Limit: 5, Window: time.Minute, Duration: 10 * time.Minute},
		mustJail(t, "attacks:signature,crs=2/10m for 1h"),
	}})
	if b.Rule() != "default=5/1m for 10m, attacks:crs,signature=2/10m for 1h" {
		t.Errorf("Rule = %q", b.Rule())
	}
	r := httptest.NewRequest("GET", "/", nil)
	// Rate limited requests count only in the default jail.
	for range 3 {
		if d := b.Strike(r, "192.0.2.1", "rate_limit"); d.Banned {
			t.Fatal("banned by rate limits")
		}
	}
	// An attack counts in both. The second makes both jails ban: the
	// attacks jail bans for longer.
	if d := b.Strike(r, "192.0.2.1", "signature"); d.Banned {
		t.Fatal("banned after one attack")
	}
	d := b.Strike(r, "192.0.2.2", "crs")
	if d.Banned {
		t.Fatal("other client banned")
	}
	d = b.Strike(r, "192.0.2.1", "crs")
	if !d.Banned || !d.First || d.Jail != "attacks" || d.Rule != "2/10m for 1h" || d.Duration != time.Hour || d.Count != 1 {
		t.Fatalf("second attack: %+v", d)
	}
	if c := b.Check("192.0.2.1"); !c.Banned || c.Jail != "attacks" || c.EventID != d.EventID {
		t.Errorf("Check: %+v", c)
	}
	// The default jail counts every reason.
	for range 4 {
		b.Strike(r, "192.0.2.3", "bot")
	}
	if d := b.Strike(r, "192.0.2.3", "geo"); !d.Banned || d.Jail != DefaultJail || d.Duration != 10*time.Minute {
		t.Errorf("default jail: %+v", d)
	}
	if _, err := NewBans(BanConfig{Jails: []Jail{mustJail(t, "a=1/1m"), mustJail(t, "a:bot=1/1m")}}); err == nil {
		t.Error("two jails with one name")
	}
	if _, err := NewBans(BanConfig{Jails: []Jail{mustJail(t, "a=1/1m for 2h")}, MaxDuration: time.Hour}); err == nil {
		t.Error("a jail longer than the maximum")
	}
	if _, err := NewBans(BanConfig{}); err == nil {
		t.Error("no jails")
	}
}

func TestBanIncrement(t *testing.T) {
	b, now := newTestBans(t, BanConfig{Jails: []Jail{mustJail(t, "a=1/1m for 10m")}, MaxDuration: time.Hour})
	r := httptest.NewRequest("GET", "/", nil)
	ban := func() BanDecision {
		t.Helper()
		d := b.Strike(r, "192.0.2.1", "bot")
		if !d.First {
			t.Fatalf("not banned: %+v", d)
		}
		*now = now.Add(d.Duration)
		return d
	}
	for i, want := range []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour} {
		if d := ban(); d.Duration != want || d.Count != i+1 || d.RetryAfter != want {
			t.Errorf("ban %d: %+v, want %s", i+1, d, want)
		}
	}
	// Bans are forgotten MaxDuration after the last one ended.
	*now = now.Add(time.Hour)
	if d := ban(); d.Duration != 10*time.Minute || d.Count != 1 {
		t.Errorf("after an hour without a ban: %+v", d)
	}
	*now = now.Add(59 * time.Minute)
	if d := ban(); d.Duration != 20*time.Minute || d.Count != 2 {
		t.Errorf("within the hour: %+v", d)
	}
	// A ban starts the count over, even if it is shorter than the window.
	b2, now2 := newTestBans(t, BanConfig{Jails: []Jail{mustJail(t, "a=2/1h for 1m")}})
	b2.Strike(r, "192.0.2.1", "bot")
	if d := b2.Strike(r, "192.0.2.1", "bot"); !d.First {
		t.Fatalf("not banned: %+v", d)
	}
	*now2 = now2.Add(time.Minute)
	if d := b2.Strike(r, "192.0.2.1", "bot"); d.Banned {
		t.Errorf("banned again after one strike: %+v", d)
	}
	// Other clients start over.
	if d := b.Strike(r, "192.0.2.2", "bot"); d.Duration != 10*time.Minute {
		t.Errorf("other client: %+v", d)
	}

	// Without MaxDuration, every ban is as long.
	b, now = newTestBans(t, BanConfig{Jails: []Jail{mustJail(t, "a=1/1m for 10m")}})
	for range 3 {
		d := b.Strike(r, "192.0.2.1", "bot")
		if d.Duration != 10*time.Minute || d.Count != 1 {
			t.Errorf("without a maximum: %+v", d)
		}
		*now = now.Add(d.Duration)
	}
	if len(b.offences) != 0 {
		t.Errorf("%d offences without a maximum", len(b.offences))
	}
}

func TestParseClient(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":            "192.0.2.1/32",
		" 192.0.2.1/32 ":       "192.0.2.1/32",
		"::ffff:192.0.2.1":     "192.0.2.1/32",
		"2001:db8::1":          "2001:db8::/64",
		"2001:db8:0:0:ff::7":   "2001:db8::/64",
		"2001:db8::/64":        "2001:db8::/64",
		"2001:db8:1:2::/64":    "2001:db8:1:2::/64",
		"::ffff:192.0.2.1/128": "",
	} {
		p, err := ParseClient(in)
		if want == "" {
			if err == nil {
				t.Errorf("ParseClient(%q) = %s", in, p)
			}
			continue
		}
		if err != nil || p.String() != want {
			t.Errorf("ParseClient(%q) = %s, %v; want %s", in, p, err, want)
		}
	}
	for _, in := range []string{"", "example.com", "192.0.2.0/24", "192.0.2.1/31", "2001:db8::1/64", "2001:db8::/48", "2001:db8::/128"} {
		if p, err := ParseClient(in); err == nil {
			t.Errorf("ParseClient(%q) = %s", in, p)
		}
	}
}

func TestManualBan(t *testing.T) {
	b, now := newTestBans(t, BanConfig{Jails: []Jail{mustJail(t, "a=2/1m for 10m")}, MaxDuration: time.Hour,
		Exempt: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	client := netip.MustParsePrefix("192.0.2.1/32")
	info, err := b.Ban(client, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if info.Jail != ManualJail || info.RetryAfter != 86400 || info.EventID == "" {
		t.Errorf("Ban: %+v", info)
	}
	if c := b.Check("192.0.2.1"); !c.Banned || c.Jail != ManualJail || c.Rule != "" || !b.bannedKey(client) {
		t.Errorf("Check: %+v", c)
	}
	if _, err := b.Ban(netip.MustParsePrefix("10.1.2.3/32"), time.Hour); err == nil {
		t.Error("exempt client banned")
	}
	if _, err := b.Ban(client, 0); err == nil {
		t.Error("a ban of zero")
	}
	*now = now.Add(time.Hour)
	list := b.List()
	if len(list) != 1 || list[0].Client != "192.0.2.1/32" || list[0].RetryAfter != 23*3600 {
		t.Errorf("List: %+v", list)
	}

	// Unban forgets the strikes: one more does not ban again.
	r := httptest.NewRequest("GET", "/", nil)
	b.Strike(r, "192.0.2.2", "bot")
	b.Strike(r, "192.0.2.2", "bot")
	*now = now.Add(10 * time.Minute)
	b.Strike(r, "192.0.2.2", "bot")
	if d := b.Strike(r, "192.0.2.2", "bot"); d.Count != 2 {
		t.Fatalf("second ban: %+v", d)
	}
	key := netip.MustParsePrefix("192.0.2.2/32")
	if !b.Unban(key) || b.Check("192.0.2.2").Banned || b.Unban(key) {
		t.Fatal("Unban")
	}
	if d := b.Strike(r, "192.0.2.2", "bot"); d.Banned {
		t.Error("banned after one strike after Unban")
	}
	if d := b.Strike(r, "192.0.2.2", "bot"); d.Count != 1 {
		t.Errorf("earlier bans remembered after Unban: %+v", d)
	}
	// Unban forgets the strikes of a client that is not banned too.
	b.Strike(r, "192.0.2.3", "bot")
	if b.Unban(netip.MustParsePrefix("192.0.2.3/32")) {
		t.Error("Unban of a client that was not banned")
	}
	if d := b.Strike(r, "192.0.2.3", "bot"); d.Banned {
		t.Error("strikes kept after Unban")
	}
}

func TestBanState(t *testing.T) {
	cfg := BanConfig{Jails: []Jail{mustJail(t, "a=1/1m for 10m")}, MaxDuration: time.Hour}
	b, now := newTestBans(t, cfg)
	r := httptest.NewRequest("GET", "/", nil)
	b.Strike(r, "192.0.2.1", "bot")
	*now = now.Add(10 * time.Minute)
	first := b.Strike(r, "192.0.2.1", "bot") // the second ban: 20m
	b.Strike(r, "2001:db8::1", "bot")
	b.Ban(netip.MustParsePrefix("10.0.0.1/32"), time.Hour)
	b.Strike(r, "198.51.100.1", "bot")
	*now = now.Add(15 * time.Minute) // 198.51.100.1 and 2001:db8:: are not banned anymore
	var buf bytes.Buffer
	if err := b.Save(&buf); err != nil {
		t.Fatal(err)
	}

	// The exempt clients have changed.
	cfg.Exempt = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	b2, now2 := newTestBans(t, cfg)
	*now2 = *now
	n, err := b2.Load(bytes.NewReader(buf.Bytes()))
	if err != nil || n != 1 {
		t.Fatalf("Load: %d, %v\n%s", n, err, buf.String())
	}
	c := b2.Check("192.0.2.1")
	if !c.Banned || c.EventID != first.EventID || c.Count != 2 || c.RetryAfter != 5*time.Minute || c.Rule != "1/1m for 10m" {
		t.Errorf("loaded ban: %+v", c)
	}
	if b2.Check("10.0.0.1").Banned || b2.Check("198.51.100.1").Banned {
		t.Error("exempt or ended bans loaded")
	}
	// The offences are kept: the next ban of 2001:db8::/64 is its second.
	if d := b2.Strike(r, "2001:db8::2", "bot"); d.Count != 2 || d.Duration != 20*time.Minute {
		t.Errorf("ban after loading: %+v", d)
	}

	for _, bad := range []string{"", "{", `{"version": 2, "bans": []}`} {
		if _, err := b2.Load(strings.NewReader(bad)); err == nil {
			t.Errorf("Load(%q) succeeded", bad)
		}
	}
	// Invalid entries are skipped.
	if n, err := b2.Load(strings.NewReader(`{"version": 1, "bans": [{"client": "x", "until": "2030-01-01T00:00:00Z"}, {"client": "192.0.2.0/24", "until": "2030-01-01T00:00:00Z"}]}`)); err != nil || n != 0 {
		t.Errorf("invalid entries: %d, %v", n, err)
	}
}

func TestBanStateFile(t *testing.T) {
	b, _ := newTestBans(t, BanConfig{Jails: []Jail{mustJail(t, "a=1/1m")}})
	path := filepath.Join(t.TempDir(), "bans.json")
	if n, err := b.LoadFile(path); err != nil || n != 0 {
		t.Fatalf("missing file: %d, %v", n, err)
	}
	b.Ban(netip.MustParsePrefix("192.0.2.1/32"), time.Hour)
	if err := b.SaveFile(path); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file: %v, %v", fi, err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}
	b2, now2 := newTestBans(t, BanConfig{Jails: []Jail{mustJail(t, "a=1/1m")}})
	*now2 = b.now()
	if n, err := b2.LoadFile(path); err != nil || n != 1 || !b2.Check("192.0.2.1").Banned {
		t.Errorf("LoadFile: %d, %v", n, err)
	}
	os.WriteFile(path, []byte("{"), 0o600)
	if _, err := b2.LoadFile(path); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("invalid file: %v", err)
	}
	if err := b.SaveFile(filepath.Join(t.TempDir(), "missing", "bans.json")); err == nil {
		t.Error("saved to a missing directory")
	}
}

func TestRunSaver(t *testing.T) {
	b, err := NewBans(BanConfig{Jails: []Jail{mustJail(t, "a=1/1m")}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bans.json")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.RunSaver(ctx, path, 10*time.Millisecond); close(done) }()
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(path); err == nil {
		t.Error("saved without a change")
	}
	b.Ban(netip.MustParsePrefix("192.0.2.1/32"), time.Hour)
	deadline := time.Now().Add(2 * time.Second)
	for {
		data, _ := os.ReadFile(path)
		if bytes.Contains(data, []byte("192.0.2.1/32")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not saved after a change")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestBanAdmin(t *testing.T) {
	b, _ := newTestBans(t, BanConfig{Jails: []Jail{{Name: DefaultJail, Limit: 1, Window: time.Minute, Duration: time.Minute}, mustJail(t, "attacks:crs,signature=5/10m for 1h")},
		MaxDuration: 24 * time.Hour, Exempt: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	h := b.AdminHandler()
	do := func(method, target string) (int, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
		var v map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatalf("%s %s: %d %q", method, target, rec.Code, rec.Body)
		}
		if rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s: headers %v", method, target, rec.Header())
		}
		return rec.Code, v
	}
	code, v := do("GET", "/bans")
	js, _ := json.Marshal(v)
	if code != 200 || string(js) != `{"bans":[],"jails":[{"name":"default","reasons":["*"],"rule":"1/1m for 1m"},{"name":"attacks","reasons":["crs","signature"],"rule":"5/10m for 1h"}],"max_duration":"24h"}` {
		t.Errorf("GET: %d %s", code, js)
	}
	for _, target := range []string{"/bans?client=x&duration=1h", "/bans?client=192.0.2.1", "/bans?client=192.0.2.1&duration=-1h", "/bans?client=10.0.0.1&duration=1h"} {
		if code, v := do("POST", target); code != 400 || v["error"] == "" {
			t.Errorf("POST %s: %d %v", target, code, v)
		}
	}
	if code, v := do("POST", "/bans?client=2001:db8::1&duration=2h"); code != 200 || v["client"] != "2001:db8::/64" || v["jail"] != "manual" || v["retry_after"] != 7200.0 {
		t.Errorf("POST: %d %v", code, v)
	}
	if !b.Check("2001:db8::ffff").Banned {
		t.Error("not banned")
	}
	if code, v := do("GET", "/bans"); code != 200 || len(v["bans"].([]any)) != 1 {
		t.Errorf("GET after a ban: %d %v", code, v)
	}
	if code, v := do("DELETE", "/bans?client=2001:db8::/64"); code != 200 || v["unbanned"] != true {
		t.Errorf("DELETE: %d %v", code, v)
	}
	if code, v := do("DELETE", "/bans?client=2001:db8::1"); code != 404 || v["unbanned"] != false {
		t.Errorf("DELETE again: %d %v", code, v)
	}
	if code, _ := do("DELETE", "/bans?client=nope"); code != 400 {
		t.Errorf("DELETE invalid: %d", code)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("PUT", "/bans", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d", rec.Code)
	}
}
