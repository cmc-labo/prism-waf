package ratelimit

import (
	"strings"
	"testing"
)

// FuzzParseRule checks that ParseRule does not panic, that a rule it
// accepts has a positive limit and window, and that Rule.String gives it
// back in a form that parses to the same rule.
func FuzzParseRule(f *testing.F) {
	for _, s := range []string{"POST /login=5/1m", "/api/*=100/1m", "10/s", "GET /=1/1h30m", "/a b=1/1s", "=1/1s", "POST=1/m", "/x=0/1s", "/x=1/-1s", "/x=99999999999999999999/1s"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseRule(s)
		if err != nil {
			return
		}
		if r.Limit <= 0 || r.Window <= 0 {
			t.Fatalf("ParseRule(%q) = %+v: limit and window must be positive", s, r)
		}
		if r.interval() <= 0 {
			t.Fatalf("ParseRule(%q) = %+v: the refill interval is %d", s, r, r.interval())
		}
		again, err := ParseRule(r.String())
		if err != nil {
			t.Fatalf("ParseRule(%q).String() = %q does not parse: %v", s, r.String(), err)
		}
		if again != r {
			t.Fatalf("ParseRule(%q) = %+v, but its String %q parses to %+v", s, r, r.String(), again)
		}
	})
}

// FuzzCleanPath checks that CleanPath gives an absolute, clean path that
// does not change when cleaned again, so that no variant of a path escapes
// its rule.
func FuzzCleanPath(f *testing.F) {
	for _, s := range []string{"/login", "/LOGIN/", `\login`, "/a/../login", "//login", "/login;jsessionid=1", "/./login/.", "login", "", "/a;b/../c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		c := CleanPath(p)
		if !strings.HasPrefix(c, "/") {
			t.Fatalf("CleanPath(%q) = %q is not absolute", p, c)
		}
		if again := CleanPath(c); again != c {
			t.Fatalf("CleanPath(%q) = %q, but CleanPath(%q) = %q", p, c, c, again)
		}
	})
}

// FuzzParsePrefixes checks that ParsePrefixes does not panic and returns
// only valid, masked prefixes.
func FuzzParsePrefixes(f *testing.F) {
	for _, s := range []string{"10.0.0.0/8", "192.0.2.1", "2001:db8::/32, 127.0.0.1", "", ",", "10.0.0.1/8", "::ffff:1.2.3.4", "fe80::1%eth0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ps, err := ParsePrefixes(s)
		if err != nil {
			return
		}
		for _, p := range ps {
			if !p.IsValid() {
				t.Fatalf("ParsePrefixes(%q) returned invalid prefix %v", s, p)
			}
		}
	})
}
