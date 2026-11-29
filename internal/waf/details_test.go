package waf

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cmc-labo/prism-waf/internal/audit"
	"github.com/cmc-labo/prism-waf/internal/graphql"
)

func TestEventDetails(t *testing.T) {
	for _, tc := range []struct {
		name         string
		blockDetails bool
		logEvents    bool
	}{
		{"default", false, false},
		{"block details", true, false},
		{"log events", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf, logs bytes.Buffer
			h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), Config{
				Inspector:    mustInspector(t, 0),
				Audit:        audit.New(&buf),
				Logger:       slog.New(slog.NewTextHandler(&logs, nil)),
				LogEvents:    tc.logEvents,
				BlockDetails: tc.blockDetails,
			})
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", "/search?q=1'%20OR%20'1'='1", nil))

			events := decodeEvents(t, &buf)
			if len(events) != 1 {
				t.Fatalf("%d events", len(events))
			}
			e := events[0]
			const desc = "SQL tautology that makes a condition always true, such as ' OR '1'='1"
			const message = `Blocked: SQL injection in the query string, rule SQLI-001 (` + desc + `); matched "' or '1'=".`
			if e.Rule == nil || e.Rule.Description != desc || e.Message != message {
				t.Errorf("event rule %+v, message %q", e.Rule, e.Message)
			}

			wantBody := "Forbidden\nEvent ID: " + e.ID + "\n"
			if tc.blockDetails {
				wantBody = "Forbidden\nEvent ID: " + e.ID + "\nReason: SQL injection in the query string, rule SQLI-001 (" + desc + ")\n"
			}
			if rec.Code != http.StatusForbidden || rec.Body.String() != wantBody {
				t.Errorf("response %d %q, want %q", rec.Code, rec.Body, wantBody)
			}
			// The matched data is never sent back.
			if strings.Contains(rec.Body.String(), "matched") {
				t.Errorf("response has the matched data: %q", rec.Body)
			}

			logged := strings.Contains(logs.String(), `level=WARN msg="security event" event_id=`+e.ID+` action=block reason=signature client_ip=192.0.2.1 rule=SQLI-001 category=sqli location=query method=GET`)
			if logged != tc.logEvents {
				t.Errorf("operational log (LogEvents %v):\n%s", tc.logEvents, logs.String())
			}
		})
	}
}

// GraphQL errors have the reason in their message and extensions.
func TestBlockDetailsGraphQL(t *testing.T) {
	guard, err := graphql.New(graphql.Config{Paths: []string{"/graphql"}})
	if err != nil {
		t.Fatal(err)
	}
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), Config{
		Inspector:    mustInspector(t, 0),
		GraphQL:      guard,
		BlockDetails: true,
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/graphql?query=<script>alert(1)</script>", nil))
	var res graphqlResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	const reason = "Cross-site scripting in the query string, rule XSS-001 (<script> tag)"
	if rec.Code != http.StatusForbidden || len(res.Errors) != 1 || res.Errors[0].Extensions.Reason != reason ||
		!strings.HasSuffix(res.Errors[0].Message, "; reason: "+reason) {
		t.Errorf("response %d %s", rec.Code, rec.Body)
	}
}
