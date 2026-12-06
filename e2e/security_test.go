//go:build e2e

package e2e

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"
)

// TestInternalHeaders checks that clients can neither set the headers
// that PrismWAF passes to the backend nor make the proxy drop them by
// naming them in Connection.
func TestInternalHeaders(t *testing.T) {
	t.Run("bot protection", func(t *testing.T) {
		w := startBotWAF(t, wafOptions{args: []string{"-trusted-proxies", "127.0.0.1", "-bot-verify=false"}})
		c := w.client(t, xff(browserHeaders, "198.51.100.1"))
		h := c.get("/", "Connection", "X-Prismwaf-Bot-Score, X-Prismwaf-Bot-Verified").hit(t)
		if h.Score != "0" || h.Verified != "false" || h.Category != "browser" {
			t.Errorf("backend saw %+v", h)
		}
	})
	t.Run("features off", func(t *testing.T) {
		w := startWAF(t, wafOptions{})
		h := w.client(t, browserHeaders).get("/", "X-Prismwaf-Country", "JP", "X-Prismwaf-Bot-Verified", "true").hit(t)
		if h.Country != "" || h.Verified != "" {
			t.Errorf("backend saw %+v", h)
		}
	})
}

// TestCompressedRequestBody checks that a payload in a gzip compressed
// request body is found, and that bodies that cannot be inspected are
// rejected, with the built-in signatures and with the CRS.
func TestCompressedRequestBody(t *testing.T) {
	gz := func(s string) string {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		zw.Write([]byte(s))
		zw.Close()
		return b.String()
	}
	for _, engine := range []string{"builtin", "crs"} {
		t.Run(engine, func(t *testing.T) {
			w := startWAF(t, wafOptions{args: []string{"-engine", engine}})
			c := w.client(t, browserHeaders)
			send := func(encoding, body string) response {
				return c.send("POST", "/login", "application/json", body, "Content-Encoding", encoding)
			}
			if r := send("gzip", gz(`{"user":"1' UNION SELECT password FROM users--"}`)); r.StatusCode != http.StatusForbidden {
				t.Errorf("attack in gzip body: %d", r.StatusCode)
			}
			clean := gz(`{"user":"alice","password":"secret"}`)
			if engine == "crs" {
				// The CRS forbids Content-Encoding in requests (rule
				// 920450).
				if r := send("gzip", clean); r.StatusCode != http.StatusForbidden {
					t.Errorf("clean gzip body with the CRS: %d", r.StatusCode)
				}
			} else if h := send("gzip", clean).hit(t); !strings.HasPrefix(h.Body, "\x1f") {
				// Forwarded as it was sent, compressed.
				t.Errorf("backend got %q", h.Body)
			}
			if r := send("br", "\x1b\x00\x00"); r.StatusCode != http.StatusUnsupportedMediaType {
				t.Errorf("br: %d", r.StatusCode)
			}
			if r := send("gzip", "not gzip"); r.StatusCode != http.StatusBadRequest {
				t.Errorf("invalid gzip: %d", r.StatusCode)
			}
			// 1 MiB of zeros compresses to about 1 KiB, but is over the
			// inspection limit when decompressed.
			if r := send("gzip", gz(string(make([]byte, 1<<20)))); r.StatusCode != http.StatusRequestEntityTooLarge {
				t.Errorf("zip bomb: %d", r.StatusCode)
			}
		})
	}
}
