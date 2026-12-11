package audit

import (
	"fmt"
	"strconv"
	"strings"
)

// maxDescribedData is how much of the matched data a message quotes.
const maxDescribedData = 120

// categoryNames are the names of attack categories, of the built-in
// signatures and of CRS tags ("attack-sqli").
var categoryNames = map[string]string{
	"sqli":               "SQL injection",
	"xss":                "Cross-site scripting",
	"path-traversal":     "Path traversal",
	"command-injection":  "OS command injection",
	"xxe":                "XML external entity attack",
	"jndi-injection":     "JNDI injection (Log4Shell)",
	"rce":                "Remote code execution",
	"lfi":                "Local file inclusion",
	"rfi":                "Remote file inclusion",
	"php":                "PHP injection",
	"java":               "Java attack",
	"nodejs":             "Node.js injection",
	"protocol":           "HTTP protocol attack",
	"fixation":           "Session fixation",
	"generic":            "Attack",
	"injection-generic":  "Injection",
	"multipart-header":   "Multipart header attack",
	"reputation-scanner": "Security scanner",
}

// CategoryName returns the name of an attack category for people, e.g.
// "SQL injection" for "sqli".
func CategoryName(category string) string {
	if n, ok := categoryNames[category]; ok {
		return n
	}
	if category == "" || category == "crs" {
		return "Attack"
	}
	return "Attack (" + category + ")"
}

// Describe returns a sentence for people that says what PrismWAF did and
// why: what was detected, where in the request, by which rule and what
// matched, e.g.
//
//	Blocked: SQL injection in the query string, rule SQLI-001 (SQL tautology
//	that makes a condition always true, such as ' OR '1'='1); matched
//	"' or '1'='1".
//
// The matched data is quoted with Go escapes and shortened, so the
// message is a single line.
func Describe(e *Event) string {
	return action(e) + ": " + what(e, true) + "."
}

// PublicReason returns why the request was rejected, for the client: like
// Describe, but without the matched data and the client's address, and
// only for events that are written for every request, so that each
// response can have it. It returns "" for other events, such as rate
// limits, whose status code already says why.
func PublicReason(e *Event) string {
	switch e.Reason {
	case "signature", "crs", "api", "body_too_large", "slow_request", "unsupported_encoding", "invalid_encoding":
		return what(e, false)
	}
	return ""
}

func action(e *Event) string {
	switch e.Action {
	case "block":
		return "Blocked"
	case "challenge":
		return "Challenged"
	case "detect":
		return "Detected (detection mode, not blocked)"
	}
	return "Acted on"
}

// what describes the cause of e; withData adds the matched data and the
// client.
func what(e *Event, withData bool) string {
	switch e.Reason {
	case "signature", "crs":
		return describeAttack(e, withData)
	case "body_too_large":
		if e.Request.ContentLength > 0 {
			return fmt.Sprintf("the request body (%d bytes) exceeds the inspection limit", e.Request.ContentLength)
		}
		return "the request body exceeds the inspection limit"
	case "slow_request":
		return "the request body was sent too slowly"
	case "unsupported_encoding":
		return fmt.Sprintf("the request body has a content encoding that cannot be inspected (%s)", e.Request.Headers["Content-Encoding"])
	case "invalid_encoding":
		return fmt.Sprintf("the request body cannot be decoded with its content encoding (%s)", e.Request.Headers["Content-Encoding"])
	case "api":
		return describeAPI(e)
	case "rate_limit", "failure_limit", "enumeration", "ban", "concurrency":
		return describeLimit(e, withData)
	case "bot":
		return describeBot(e)
	case "geo":
		return describeGeo(e)
	}
	return e.Reason
}

func describeAttack(e *Event, withData bool) string {
	var b strings.Builder
	switch {
	case e.Rule != nil:
		b.WriteString(CategoryName(e.Rule.Category))
	case e.CRS != nil:
		// No attack rule, e.g. a body that cannot be parsed.
		b.WriteString("rejected by")
	default:
		b.WriteString("Attack")
	}
	if e.Match != nil {
		b.WriteString(" in " + location(e.Match))
	}
	if e.Rule != nil {
		b.WriteString(", ")
		if e.Reason == "crs" {
			b.WriteString("OWASP CRS ")
		}
		b.WriteString("rule " + e.Rule.ID)
		if e.Rule.Description != "" {
			b.WriteString(" (" + e.Rule.Description + ")")
		}
	}
	if c := e.CRS; c != nil {
		if e.Rule == nil && len(c.Rules) > 0 {
			fmt.Fprintf(&b, " OWASP CRS rule %d (%s)", c.Rules[0].ID, c.Rules[0].Message)
		} else if e.Rule == nil {
			fmt.Fprintf(&b, " OWASP CRS rule %d", c.DecidingRule)
		}
		if c.AnomalyScore > 0 {
			fmt.Fprintf(&b, "; anomaly score %d", c.AnomalyScore)
			if n := len(c.Rules); n > 1 {
				fmt.Fprintf(&b, " from %d rules", n)
			}
		}
	}
	if withData && e.Match != nil && e.Match.Data != "" {
		data, cut := Truncate(matchedData(e.Match.Data), maxDescribedData)
		b.WriteString("; matched " + strconv.Quote(data))
		if cut {
			b.WriteString(" (shortened)")
		}
	}
	return b.String()
}

// matchedData returns the matched text of data. For the CRS, Coraza
// writes "Matched Data: X found within VARIABLE: value"; only X is the
// match.
func matchedData(data string) string {
	if rest, ok := strings.CutPrefix(data, "Matched Data: "); ok {
		if x, _, ok := strings.Cut(rest, " found within "); ok {
			return x
		}
	}
	return data
}

// location says where in the request a match is.
func location(m *Match) string {
	var s string
	switch m.Location {
	case "path":
		s = "the URL path"
	case "query":
		s = "the query string"
	case "header":
		s = "header " + m.Field
	case "body":
		s = "the body"
		if m.Field != "" {
			s += " at " + m.Field
		}
	case "graphql":
		s = "GraphQL argument " + m.Field
	case "grpc":
		s = "gRPC message field " + m.Field
	default:
		// A CRS variable, e.g. ARGS:q.
		s = m.Location
		if m.Field != "" {
			s += ":" + m.Field
		}
	}
	if m.Base64 {
		s += " (Base64-decoded)"
	}
	return s
}

func describeAPI(e *Event) string {
	a := e.API
	if a == nil {
		return "API request rejected"
	}
	s := map[string]string{"openapi": "OpenAPI", "graphql": "GraphQL", "grpc": "gRPC"}[a.Protocol]
	if s == "" {
		s = a.Protocol
	}
	s += " request rejected (" + strings.ReplaceAll(a.Violation, "_", " ")
	if a.Limit > 0 {
		s += fmt.Sprintf(": %d, limit %d", a.Value, a.Limit)
	}
	s += ")"
	if a.Operation != "" {
		s += " for " + a.Operation
	}
	if a.Message != "" {
		s += ": " + a.Message
	}
	return s
}

func describeLimit(e *Event, withClient bool) string {
	what := map[string]string{
		"rate_limit":    "exceeded the rate limit",
		"failure_limit": "had too many failed attempts, limit",
		"enumeration":   "requested too many distinct IDs, limit",
		"ban":           "is banned after too many rejected requests, rule",
		"concurrency":   "has too many requests in progress, limit",
	}[e.Reason]
	l := e.RateLimit
	if l == nil {
		return "client " + what
	}
	s := "client"
	if withClient {
		s += " " + l.Client
	}
	s += " " + what + " " + l.Rule
	if l.Jail != "" && l.Jail != "default" {
		s += " of jail " + l.Jail
	}
	if l.BanCount > 1 {
		s += fmt.Sprintf(" (ban %d in a row)", l.BanCount)
	}
	if l.RetryAfter > 0 {
		s += fmt.Sprintf("; retry after %ds", l.RetryAfter)
	}
	return s
}

func describeBot(e *Event) string {
	b := e.Bot
	if b == nil {
		return "client looks like a bot"
	}
	s := fmt.Sprintf("client looks like a bot (score %d", b.Score)
	if len(b.Signals) > 0 {
		s += ": " + strings.Join(b.Signals, ", ")
	}
	s += "), category " + b.Category
	if b.Name != "" {
		s += " (" + b.Name + ")"
	}
	switch b.Challenge {
	case "pow":
		s += "; proof-of-work challenge"
	case "captcha":
		s += "; CAPTCHA"
	}
	return s
}

func describeGeo(e *Event) string {
	country := e.Country
	if country == "" {
		country = "unknown"
	}
	if e.Geo != nil && e.Geo.List == "block" {
		return "country " + country + " is in the blocked countries"
	}
	return "country " + country + " is not in the allowed countries"
}
