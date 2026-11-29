package audit

import (
	"strings"
	"testing"
)

func TestDescribe(t *testing.T) {
	for _, tc := range []struct {
		name         string
		event        Event
		message, pub string
	}{
		{
			"signature in a JSON body, Base64, detection mode",
			Event{Action: "detect", Reason: "signature",
				Rule:  &Rule{ID: "XSS-001", Category: "xss", Description: "<script> tag"},
				Match: &Match{Location: "body", Field: "$.comment", Base64: true, Data: "<script>"}},
			`Detected (detection mode, not blocked): Cross-site scripting in the body at $.comment (Base64-decoded), rule XSS-001 (<script> tag); matched "<script>".`,
			"Cross-site scripting in the body at $.comment (Base64-decoded), rule XSS-001 (<script> tag)",
		},
		{
			"header, control characters and long data",
			Event{Action: "block", Reason: "signature",
				Rule:  &Rule{ID: "JNDI-001", Category: "jndi-injection"},
				Match: &Match{Location: "header", Field: "User-Agent", Data: "${jndi:\n" + strings.Repeat("a", 200)}},
			`Blocked: JNDI injection (Log4Shell) in header User-Agent, rule JNDI-001; matched "${jndi:\n` + strings.Repeat("a", 112) + `" (shortened).`,
			"JNDI injection (Log4Shell) in header User-Agent, rule JNDI-001",
		},
		{
			"CRS",
			Event{Action: "block", Reason: "crs",
				Rule:  &Rule{ID: "942100", Category: "sqli", Description: "SQL Injection Attack Detected via libinjection"},
				Match: &Match{Location: "ARGS", Field: "q", Data: "Matched Data: s&1c found within ARGS:q: 1' or 1=1"},
				CRS:   &CRS{AnomalyScore: 10, DecidingRule: 949110, Rules: []CRSRule{{ID: 942100}, {ID: 942190}}}},
			`Blocked: SQL injection in ARGS:q, OWASP CRS rule 942100 (SQL Injection Attack Detected via libinjection); anomaly score 10 from 2 rules; matched "s&1c".`,
			"SQL injection in ARGS:q, OWASP CRS rule 942100 (SQL Injection Attack Detected via libinjection); anomaly score 10 from 2 rules",
		},
		{
			"CRS without an attack rule",
			Event{Action: "block", Reason: "crs", CRS: &CRS{DecidingRule: 200002, Rules: []CRSRule{{ID: 200002, Message: "Failed to parse request body"}}}},
			"Blocked: rejected by OWASP CRS rule 200002 (Failed to parse request body).",
			"rejected by OWASP CRS rule 200002 (Failed to parse request body)",
		},
		{
			"body too large",
			Event{Action: "block", Reason: "body_too_large", Request: Request{ContentLength: 300000}},
			"Blocked: the request body (300000 bytes) exceeds the inspection limit.",
			"the request body (300000 bytes) exceeds the inspection limit",
		},
		{
			"API",
			Event{Action: "block", Reason: "api", API: &API{Protocol: "graphql", Violation: "depth", Limit: 5, Value: 8, Operation: "query Deep"}},
			"Blocked: GraphQL request rejected (depth: 8, limit 5) for query Deep.",
			"GraphQL request rejected (depth: 8, limit 5) for query Deep",
		},
		{
			"rate limit",
			Event{Action: "block", Reason: "rate_limit", RateLimit: &RateLimit{Rule: "POST /login=5/1m", Client: "203.0.113.7/32", RetryAfter: 12}},
			"Blocked: client 203.0.113.7/32 exceeded the rate limit POST /login=5/1m; retry after 12s.",
			"",
		},
		{
			"failure limit",
			Event{Action: "block", Reason: "failure_limit", RateLimit: &RateLimit{Rule: "POST /login=5/15m 401", Client: "203.0.113.7/32", RetryAfter: 60}},
			"Blocked: client 203.0.113.7/32 had too many failed attempts, limit POST /login=5/15m 401; retry after 60s.",
			"",
		},
		{
			"bot",
			Event{Action: "challenge", Reason: "bot", Bot: &Bot{Score: 60, Signals: []string{"automation_tool"}, Category: "automation", Challenge: "pow"}},
			"Challenged: client looks like a bot (score 60: automation_tool), category automation; proof-of-work challenge.",
			"",
		},
		{
			"geo",
			Event{Action: "block", Reason: "geo", Country: "XX", Geo: &Geo{List: "allow"}},
			"Blocked: country XX is not in the allowed countries.",
			"",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Describe(&tc.event); got != tc.message {
				t.Errorf("Describe =\n%q, want\n%q", got, tc.message)
			}
			if got := PublicReason(&tc.event); got != tc.pub {
				t.Errorf("PublicReason = %q, want %q", got, tc.pub)
			}
		})
	}
}
