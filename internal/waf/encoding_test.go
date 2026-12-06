package waf

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/cmc-labo/prism-waf/internal/audit"
	"github.com/cmc-labo/prism-waf/internal/crs"
)

const sqli = `{"user":"1' UNION SELECT password FROM users--"}`

func gzipped(s string) string {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.String()
}

func deflated(s string) string {
	var b bytes.Buffer
	zw := zlib.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.String()
}

func encodedRequest(encoding, body string) *http.Request {
	r := browserRequest("POST", "/login", "application/json", body)
	if encoding != "" {
		r.Header.Set("Content-Encoding", encoding)
	}
	return r
}

func TestCompressedBody(t *testing.T) {
	for _, tc := range []struct {
		name, encoding, body string
		status               int
		reason               string
	}{
		{"gzip attack", "gzip", gzipped(sqli), 403, "signature"},
		{"x-gzip attack", "X-Gzip", gzipped(sqli), 403, "signature"},
		{"deflate attack", "deflate", deflated(sqli), 403, "signature"},
		{"twice", "deflate, gzip", gzipped(deflated(sqli)), 403, "signature"},
		{"identity", "identity", sqli, 403, "signature"},
		{"clean gzip", "gzip", gzipped(`{"user":"alice"}`), 200, ""},
		{"three times", "gzip, gzip, gzip", gzipped(gzipped(gzipped(sqli))), 415, "unsupported_encoding"},
		{"br", "br", "\x1b\x00", 415, "unsupported_encoding"},
		{"invalid gzip", "gzip", "not gzip", 400, "invalid_encoding"},
		{"truncated gzip", "gzip", gzipped(sqli)[:20], 400, "invalid_encoding"},
		{"zip bomb", "gzip", gzipped(string(make([]byte, DefaultMaxBodySize+1))), 413, "body_too_large"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []byte
			cfg := Config{Inspector: mustInspector(t, 0)}
			var buf bytes.Buffer
			cfg.Audit = audit.New(&buf)
			h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got, _ = io.ReadAll(r.Body) }), cfg)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, encodedRequest(tc.encoding, tc.body))
			if rec.Code != tc.status || tc.reason != "" && !bytes.Contains(buf.Bytes(), []byte(`"reason":"`+tc.reason+`"`)) {
				t.Errorf("%d, audit %s", rec.Code, buf.String())
			}
			if tc.status == 200 && string(got) != tc.body {
				t.Errorf("backend got %q, not the body as sent", got)
			}
		})
	}

	// In detection mode, a body that cannot be inspected is forwarded and
	// logged.
	cfg := Config{Inspector: mustInspector(t, 0), Mode: ModeDetect}
	rec, events := serveWithAudit(t, cfg, encodedRequest("br", "\x1b\x00"))
	if rec.Code != 200 || len(events) != 1 || events[0].Reason != "unsupported_encoding" || events[0].Action != "detect" ||
		audit.Describe(&events[0]) != "Detected (detection mode, not blocked): the request body has a content encoding that cannot be inspected (br)." {
		t.Errorf("%d %+v", rec.Code, events)
	}
}

// TestCompressedBodyCRS checks that the CRS rejects compressed request
// bodies by its policy (rule 920450), and inspects them decoded when the
// rule is removed.
func TestCompressedBodyCRS(t *testing.T) {
	rec, events := serveWithAudit(t, crsOnly(t), encodedRequest("gzip", gzipped(`{"user":"alice"}`)))
	if rec.Code != 403 || len(events) != 1 || events[0].CRS == nil || events[0].CRS.Rules[0].ID != 920450 {
		t.Errorf("%d %+v", rec.Code, events)
	}

	rules := filepath.Join(t.TempDir(), "allow-encoding.conf")
	os.WriteFile(rules, []byte("SecRuleRemoveById 920450\n"), 0o600)
	engine, err := crs.New(crs.Config{RulesAfter: []string{rules}})
	if err != nil {
		t.Fatal(err)
	}
	in, _ := NewInspector(nil, 0)
	cfg := Config{Inspector: in, CRS: engine}
	if rec, _ := serveWithAudit(t, cfg, encodedRequest("gzip", gzipped(`{"user":"alice"}`))); rec.Code != 200 {
		t.Errorf("clean: %d", rec.Code)
	}
	rec, events = serveWithAudit(t, cfg, encodedRequest("gzip", gzipped(sqli)))
	if rec.Code != 403 || len(events) != 1 || events[0].Reason != "crs" {
		t.Errorf("attack: %d %+v", rec.Code, events)
	}
	if rec, _ := serveWithAudit(t, cfg, encodedRequest("br", "\x1b\x00")); rec.Code != 415 {
		t.Errorf("br: %d", rec.Code)
	}
}

func TestStripInternalHeaders(t *testing.T) {
	h := http.Header{
		"X-Prismwaf-Country":      {"JP"},
		"X_prismwaf_bot_verified": {"true"},
		"X-Prismwaf-Anything":     {"1"},
		"X-Other":                 {"kept"},
		"Connection":              {"keep-alive, X-Prismwaf-Bot-Score", "x_prismwaf_country,Upgrade"},
	}
	stripInternalHeaders(h)
	if len(h) != 2 || h.Get("X-Other") != "kept" || h.Get("Connection") != "keep-alive, Upgrade" {
		t.Errorf("%v", h)
	}
	h = http.Header{"Connection": {"X-Prismwaf-Bot-Score"}}
	stripInternalHeaders(h)
	if len(h) != 0 {
		t.Errorf("%v", h)
	}
	h = http.Header{"Connection": {"close"}}
	if stripInternalHeaders(h); h.Get("Connection") != "close" {
		t.Errorf("%v", h)
	}
}
