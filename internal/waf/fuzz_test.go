package waf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

var jsonSeeds = []string{
	`{"user":{"name":"x' OR '1'='1"}}`, `[1,"a",{"b":null}]`, `"str"`, `{"a":"<script>"}`,
	`{"a":1,"a":"dup"}`, `{"a":[[[["deep"]]]]}`, `{"a":"x"} trailing`, `{"a":}`, `{"\ud800":"\udc00"}`, ``, `  `, `1e999`,
}

// FuzzWalkJSON compares walkJSON with encoding/json: it must accept
// exactly the documents that encoding/json accepts, and visit every key
// and string value that encoding/json decodes. A string it skipped would
// not be inspected.
func FuzzWalkJSON(f *testing.F) {
	for _, s := range jsonSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var got []string
		err := walkJSON(data, func(value string, path func() string) error {
			got = append(got, value)
			path()
			return nil
		})
		valid := json.Valid(data)
		if len(bytes.TrimSpace(data)) == 0 {
			// No value: nothing to inspect. Bodies are only inspected
			// when they are not empty.
			valid = err == nil
		}
		if valid != (err == nil) {
			t.Fatalf("walkJSON(%q) error %v, but json.Valid = %v", data, err, valid)
		}
		if !valid {
			return
		}
		var want []string
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("decoding %q: %v", data, err)
			}
			if s, ok := tok.(string); ok {
				want = append(want, s)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("walkJSON(%q) visited %q, encoding/json decodes %q", data, got, want)
		}
	})
}

// FuzzWalkXML checks that walkXML does not panic.
func FuzzWalkXML(f *testing.F) {
	for _, s := range []string{
		`<a x="1">t<b>u</b><!-- c --><![CDATA[d]]></a>`, `<?xml version="1.0"?><a/>`,
		`<!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd">]><a>&e;</a>`, `<a>&lt;&amp;&#60;</a>`,
		`<a><b></a>`, `<a xmlns:x="u"><x:b x:c="d"/></a>`, `text`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		walkXML(data, func(value string, path func() string) error {
			path()
			return nil
		})
	})
}

// FuzzInspect sends arbitrary requests to the inspector. It must not panic
// and, unless it rejects the body, must leave the body unchanged for the
// backend.
func FuzzInspect(f *testing.F) {
	for _, s := range []struct{ path, query, header, ctype, encoding, body string }{
		{"/search", "q=shoes", "Mozilla/5.0", "", "", ""},
		{"/a", "id=1%20UNION%20SELECT", "x", "application/x-www-form-urlencoded", "", "a=b&c=%27"},
		{"/api", "", "${jndi:ldap://x}", "application/json", "", `{"a":"<script>"}`},
		{"/x", "", "", "application/xml", "", `<a>&lt;script&gt;</a>`},
		{"/x", "", "", "text/plain", "gzip", "\x1f\x8b\x08\x00not gzip"},
		{"/x", "", "", "application/json", "deflate, gzip", "x"},
		{"/..%2f..%2fetc/passwd", "", "", "multipart/form-data; boundary=x", "", "--x\r\n\r\nv\r\n--x--"},
	} {
		f.Add(s.path, s.query, s.header, s.ctype, s.encoding, []byte(s.body))
	}
	in, err := NewInspector(DefaultSignatures, 4096)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, path, query, header, ctype, encoding string, body []byte) {
		r := &http.Request{
			Method: http.MethodPost,
			URL:    &url.URL{Path: path, RawQuery: query},
			Header: http.Header{"User-Agent": {header}, "Content-Type": {ctype}},
			Body:   io.NopCloser(bytes.NewReader(body)),
		}
		if encoding != "" {
			r.Header.Set("Content-Encoding", encoding)
		}
		r.ContentLength = int64(len(body))
		if _, err := in.Inspect(r); err != nil {
			return
		}
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("the body for the backend is %q, want %q", got, body)
		}
	})
}

// FuzzInspectEncoded checks that encoding a detected payload does not hide
// it: if a value is detected, it must also be detected with every byte
// percent-encoded, as a backend would decode it.
func FuzzInspectEncoded(f *testing.F) {
	for _, s := range []string{
		"' OR '1'='1", "1 UNION SELECT password FROM users", "<script>alert(1)</script>",
		"<img src=x onerror=alert(1)>", "../../etc/passwd", `..\..\windows\win.ini`, "; cat /etc/passwd",
		"${jndi:ldap://x/a}", "un/**/ion sel/**/ect", "javascript:alert(1)", "harmless text",
	} {
		f.Add(s)
	}
	in, err := NewInspector(DefaultSignatures, 4096)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if in.InspectValue(LocationQuery, "", s) == nil {
			return
		}
		// NUL is removed after decoding, to join keywords split by it
		// ("<scr%00ipt>"), so "<script\x000" matches only in its raw form
		// and "<script0" is no tag: not an evasion.
		if strings.Contains(s, "\x00") {
			return
		}
		// Normalization decodes a bounded number of times; leave room for
		// one more round.
		if strings.Count(s, "%") > 0 && strings.Contains(s, "%25") {
			return
		}
		var b strings.Builder
		for i := range len(s) {
			fmt.Fprintf(&b, "%%%02X", s[i])
		}
		if in.InspectValue(LocationQuery, "", b.String()) == nil {
			t.Fatalf("%q is detected, but not its percent-encoded form %q", s, b.String())
		}
	})
}

// FuzzClientIP checks that the client address is always the TCP peer or an
// address from X-Forwarded-For, never something a client made up that is
// not an address, and that untrusted peers cannot choose it.
func FuzzClientIP(f *testing.F) {
	for _, s := range []struct{ remote, xff string }{
		{"10.0.0.1:1234", "203.0.113.5"}, {"192.0.2.1:1", "1.2.3.4"}, {"10.0.0.1:1", "1.2.3.4, 10.0.0.2"},
		{"10.0.0.1:1", "garbage, 1.2.3.4"}, {"[::ffff:10.0.0.1]:1", "::ffff:1.2.3.4"}, {"bad", "1.2.3.4"}, {"10.0.0.1:1", ""},
	} {
		f.Add(s.remote, s.xff)
	}
	tp, err := ParseTrustedProxies("10.0.0.0/8, 127.0.0.1")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, remote, xff string) {
		r := &http.Request{RemoteAddr: remote, Header: http.Header{"X-Forwarded-For": {xff}}}
		got := tp.ClientIP(r)
		host, _, err := net.SplitHostPort(remote)
		if err != nil {
			host = remote
		}
		peer, err := netip.ParseAddr(host)
		if err != nil || !tp.contains(peer) {
			if got != host {
				t.Fatalf("untrusted peer %q with X-Forwarded-For %q: client %q, want the peer", remote, xff, got)
			}
			return
		}
		a, err := netip.ParseAddr(got)
		if err != nil {
			t.Fatalf("ClientIP = %q is not an address (peer %q, X-Forwarded-For %q)", got, remote, xff)
		}
		if a == peer.Unmap() {
			return
		}
		for _, hop := range strings.Split(xff, ",") {
			if h, err := netip.ParseAddr(strings.TrimSpace(hop)); err == nil && h.Unmap() == a {
				return
			}
		}
		t.Fatalf("ClientIP = %q is neither the peer %q nor in X-Forwarded-For %q", got, remote, xff)
	})
}
