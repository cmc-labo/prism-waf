package waf

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/cmc-labo/prism-waf/internal/normalize"
)

// DefaultMaxBodySize is the default limit for request bodies that are
// buffered for inspection. It matches ModSecurity's default for request
// bodies without files. Inspection time grows linearly with body size: a
// body crafted to defeat the signature prefilters costs roughly 100ms of
// CPU at this size.
const DefaultMaxBodySize = 128 << 10 // 128 KiB

// ErrBodyTooLarge is returned when a request body exceeds the inspection
// limit, also after it is decompressed.
var ErrBodyTooLarge = errors.New("waf: request body too large to inspect")

// ErrUnsupportedEncoding is returned for a request body with a
// Content-Encoding other than gzip, deflate or identity: it cannot be
// inspected, but the backend may decode it.
var ErrUnsupportedEncoding = errors.New("waf: request body has a content encoding that cannot be inspected")

// ErrInvalidEncoding is returned for a request body that cannot be
// decoded with its Content-Encoding.
var ErrInvalidEncoding = errors.New("waf: request body cannot be decoded with its content encoding")

// maxContentEncodings limits the encodings applied to one body.
const maxContentEncodings = 2

// Location identifies the part of a request where a signature matched.
type Location string

const (
	LocationPath   Location = "path"
	LocationQuery  Location = "query"
	LocationHeader Location = "header"
	LocationBody   Location = "body"
	// LocationGraphQL is a string argument of a GraphQL query.
	LocationGraphQL Location = "graphql"
	// LocationGRPC is a string in a gRPC message.
	LocationGRPC Location = "grpc"
)

// Match describes a signature hit.
type Match struct {
	Signature Signature
	Location  Location
	// Field is the header name for LocationHeader, the path of the value
	// for a parsed JSON or XML body (e.g. "$.user.name" or
	// "/order/item/@id"), the argument for LocationGraphQL (e.g.
	// "user(name)"), the message and field for LocationGRPC (e.g.
	// "[0].user.name"), and empty otherwise.
	Field string
	// Base64 reports whether the match was found in Base64-decoded data.
	Base64 bool
	// Value is the raw value of the inspected part: the escaped path, the
	// raw query string, the header value, the body, or the decoded value of
	// a JSON or XML field.
	Value string
	// Data is the text the signature matched, taken from the normalized
	// form of Value that matched.
	Data string
}

// Inspector checks requests against a set of signatures.
type Inspector struct {
	signatures  []compiledSignature
	maxBodySize int64
}

type compiledSignature struct {
	Signature
	re *regexp.Regexp
}

// find reports whether the signature matches text and returns the matched
// substring. The cheaper MatchString runs first, so the cost of extracting
// the match is only paid for requests that are blocked.
func (s *compiledSignature) find(text string) (string, bool) {
	if s.re == nil {
		if strings.Contains(text, s.Pattern) {
			return s.Pattern, true
		}
		return "", false
	}
	if len(s.Keywords) > 0 && !containsAny(text, s.Keywords) {
		return "", false
	}
	if !s.re.MatchString(text) {
		return "", false
	}
	return s.re.FindString(text), true
}

func containsAny(s string, substrs []string) bool {
	for _, sub := range substrs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// NewInspector returns an Inspector using the given signatures. Patterns are
// matched case-insensitively. maxBodySize <= 0 selects DefaultMaxBodySize.
func NewInspector(signatures []Signature, maxBodySize int64) (*Inspector, error) {
	if maxBodySize <= 0 {
		maxBodySize = DefaultMaxBodySize
	}
	sigs := make([]compiledSignature, len(signatures))
	for i, s := range signatures {
		cs := compiledSignature{Signature: s}
		switch {
		case (s.Pattern == "") == (s.Regex == ""):
			return nil, fmt.Errorf("waf: signature %s: exactly one of Pattern and Regex must be set", s.ID)
		case s.Pattern != "" && len(s.Keywords) > 0:
			return nil, fmt.Errorf("waf: signature %s: Keywords requires Regex", s.ID)
		case s.Regex != "":
			re, err := regexp.Compile(s.Regex)
			if err != nil {
				return nil, fmt.Errorf("waf: signature %s: %w", s.ID, err)
			}
			cs.re = re
			cs.Keywords = make([]string, len(s.Keywords))
			for j, k := range s.Keywords {
				cs.Keywords[j] = strings.ToLower(k)
			}
		default:
			cs.Pattern = strings.ToLower(s.Pattern)
		}
		sigs[i] = cs
	}
	return &Inspector{signatures: sigs, maxBodySize: maxBodySize}, nil
}

// Inspect checks the path, query string, headers and body of r, in that
// order, and returns the first match, or nil if the request is clean.
//
// The body is read into memory and r.Body and r.GetBody are replaced so the
// request can still be forwarded, and retried. Bodies larger than the configured limit are rejected
// with ErrBodyTooLarge rather than partially inspected; r.Body is then left
// intact, so the request can still be forwarded in detection mode.
func (in *Inspector) Inspect(r *http.Request) (*Match, error) {
	if len(in.signatures) == 0 {
		// Only buffer the body and enforce its size limits, e.g. for the
		// CRS.
		_, err := in.Body(r)
		return nil, err
	}
	if m := in.InspectHead(r); m != nil {
		return m, nil
	}

	body, err := in.Body(r)
	if err != nil {
		return nil, err
	}
	if len(body) > 0 {
		return in.inspectBody(r.Header.Get("Content-Type"), body), nil
	}
	return nil, nil
}

// InspectHead checks the path, query string and headers of r, in that
// order, and returns the first match, or nil.
func (in *Inspector) InspectHead(r *http.Request) *Match {
	if m := in.match(LocationPath, "", r.URL.EscapedPath(), normalize.Options{}); m != nil {
		return m
	}
	if m := in.match(LocationQuery, "", r.URL.RawQuery, normalize.Options{PlusAsSpace: true}); m != nil {
		return m
	}
	for name, values := range r.Header {
		for _, v := range values {
			if m := in.match(LocationHeader, name, v, normalize.Options{PlusAsSpace: true}); m != nil {
				return m
			}
		}
	}
	return nil
}

// InspectValue checks a single decoded value, such as a GraphQL argument
// or a string in a gRPC message.
func (in *Inspector) InspectValue(loc Location, field, value string) *Match {
	return in.match(loc, field, value, normalize.Options{})
}

// inspectBody checks a request body. JSON and XML bodies are parsed and
// each value is checked on its own, with Match.Field set to its path.
// Bodies that are not valid UTF-8 or fail to parse are checked as a whole,
// as are bodies of other types, so a malformed document cannot hide a
// payload from inspection.
func (in *Inspector) inspectBody(contentType string, body []byte) *Match {
	var walk func([]byte, visitFunc) error
	switch bodyFormatOf(contentType) {
	case formatJSON:
		walk = walkJSON
	case formatXML:
		walk = walkXML
	}
	// Parsers replace invalid UTF-8, which would hide overlong encodings
	// that normalization decodes in the raw body.
	if walk != nil && utf8.Valid(body) {
		var m *Match
		err := walk(body, func(value string, path func() string) error {
			if m = in.match(LocationBody, "", value, normalize.Options{}); m != nil {
				m.Field = path()
				return errStopWalk
			}
			return nil
		})
		if m != nil || err == nil {
			return m
		}
	}
	opts := normalize.Options{PlusAsSpace: isFormEncoded(contentType)}
	return in.match(LocationBody, "", string(body), opts)
}

// Body buffers the request body, restores it on r, and returns it decoded
// with its Content-Encoding (gzip or deflate), as the backend may decode
// it: a payload in a compressed body must not escape inspection. The
// decoded body is limited like the raw one, so a small "zip bomb" cannot
// use up memory.
func (in *Inspector) Body(r *http.Request) ([]byte, error) {
	body, err := in.readBody(r)
	if err != nil {
		return nil, err
	}
	return decodeBody(r.Header, body, in.maxBodySize)
}

// contentEncodings returns the encodings of a body in the order they were
// applied, without identity.
func contentEncodings(h http.Header) []string {
	var encs []string
	for _, v := range h.Values("Content-Encoding") {
		for e := range strings.SplitSeq(v, ",") {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" && e != "identity" {
				encs = append(encs, e)
			}
		}
	}
	return encs
}

// decodeBody undoes the Content-Encoding of a body, up to max bytes.
func decodeBody(h http.Header, body []byte, max int64) ([]byte, error) {
	encs := contentEncodings(h)
	if len(encs) == 0 {
		return body, nil
	}
	if len(body) == 0 {
		return body, nil
	}
	if len(encs) > maxContentEncodings {
		return nil, ErrUnsupportedEncoding
	}
	for i := len(encs) - 1; i >= 0; i-- {
		var rd io.Reader
		var err error
		switch encs[i] {
		case "gzip", "x-gzip":
			rd, err = gzip.NewReader(bytes.NewReader(body))
		case "deflate": // zlib, as in HTTP
			rd, err = zlib.NewReader(bytes.NewReader(body))
		default:
			return nil, ErrUnsupportedEncoding
		}
		if err != nil {
			return nil, ErrInvalidEncoding
		}
		decoded, err := io.ReadAll(io.LimitReader(rd, max+1))
		if err != nil {
			return nil, ErrInvalidEncoding
		}
		if int64(len(decoded)) > max {
			return nil, ErrBodyTooLarge
		}
		body = decoded
	}
	return body, nil
}

// readBody buffers the request body and restores it on r.
func (in *Inspector) readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	if r.ContentLength > in.maxBodySize {
		return nil, ErrBodyTooLarge
	}
	orig := r.Body
	body, err := io.ReadAll(io.LimitReader(orig, in.maxBodySize+1))
	if err != nil {
		orig.Close()
		return nil, err
	}
	if int64(len(body)) > in.maxBodySize {
		// A body of unknown length turned out to be too large. Put back
		// what was read, followed by the unread rest of the stream.
		r.Body = readCloser{io.MultiReader(bytes.NewReader(body), orig), orig}
		return nil, ErrBodyTooLarge
	}
	orig.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	// Let the proxy send the body again when it retries on another backend.
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
	return body, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}

// candidate is one form of an inspected value.
type candidate struct {
	text   string
	base64 bool
}

// match checks raw against every signature, trying each form returned by
// candidates.
func (in *Inspector) match(loc Location, field, raw string, opts normalize.Options) *Match {
	if raw == "" || len(in.signatures) == 0 {
		return nil
	}
	cands := candidates(raw, opts)
	for _, s := range in.signatures {
		for _, c := range cands {
			if data, ok := s.find(c.text); ok {
				return &Match{
					Signature: s.Signature,
					Location:  loc,
					Field:     field,
					Base64:    c.base64,
					Value:     raw,
					Data:      data,
				}
			}
		}
	}
	return nil
}

// candidates returns the forms of raw that signatures are matched against:
//
//   - the raw value, lowercased
//   - the normalized value
//   - the normalized value with SQL comments replaced by spaces
//   - the normalized value with split keywords joined back together
//
// plus the last three forms of each Base64-encoded token found in raw.
func candidates(raw string, opts normalize.Options) []candidate {
	var out []candidate
	seen := map[string]bool{}
	add := func(text string, b64 bool) {
		if !seen[text] {
			seen[text] = true
			out = append(out, candidate{text: text, base64: b64})
		}
	}
	addForms := func(normalized string, b64 bool) {
		add(normalized, b64)
		add(normalize.StripSQLComments(normalized), b64)
		add(normalize.JoinSplitKeywords(normalized), b64)
	}

	add(normalize.CollapseSpaces(strings.ToLower(raw)), false)
	addForms(normalize.Normalize(raw, opts), false)
	for _, decoded := range normalize.DecodeBase64(raw) {
		addForms(normalize.Normalize(decoded, normalize.Options{}), true)
	}
	return out
}

func isFormEncoded(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == "application/x-www-form-urlencoded"
}
