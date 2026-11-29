//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"testing"
)

// TestEventDetails checks the context of detections: the message and rule
// description in audit events by default, and with -block-details and
// -log-events the reason in the response and a line in the operational
// log, for the built-in signatures and the CRS.
func TestEventDetails(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		w := startWAF(t, wafOptions{})
		resp := w.client(t, browserHeaders).get(sqli)
		if resp.StatusCode != http.StatusForbidden || strings.Contains(resp.body, "Reason:") {
			t.Fatalf("status %d\n%s", resp.StatusCode, resp.body)
		}
		e := w.eventByID(t, eventID(t, resp))
		if e.Rule == nil || e.Rule.Description != "SQL tautology that makes a condition always true, such as ' OR '1'='1" ||
			e.Message != `Blocked: SQL injection in the query string, rule SQLI-001 (SQL tautology that makes a condition always true, such as ' OR '1'='1); matched "' or '1'=".` {
			t.Errorf("event rule %+v, message %q", e.Rule, e.Message)
		}
		if strings.Contains(w.stderr.String(), "security event") {
			t.Errorf("security event logged without -log-events")
		}
	})

	t.Run("block details and log events", func(t *testing.T) {
		w := startWAF(t, wafOptions{args: []string{"-engine", "both", "-block-details", "-log-events"}})
		w.waitLog(t, "level=WARN", "block details enabled")
		c := w.client(t, crsHeaders)

		resp := c.get(sqli)
		id := eventID(t, resp)
		if want := "Reason: SQL injection in the query string, rule SQLI-001 (SQL tautology that makes a condition always true, such as ' OR '1'='1)"; resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.body, want) {
			t.Errorf("signature: status %d\n%s", resp.StatusCode, resp.body)
		}
		w.waitLog(t, "level=WARN", `msg="security event"`, "event_id="+id, "action=block", "reason=signature", "rule=SQLI-001", "category=sqli", "location=query", `message="Blocked: SQL injection in the query string`)

		// Only the CRS detects this one: a scanner's User-Agent.
		resp = c.get("/", "User-Agent", "sqlmap/1.8#stable (https://sqlmap.org)")
		e := w.eventByID(t, eventID(t, resp))
		if resp.StatusCode != http.StatusForbidden || e.Reason != "crs" || e.Rule == nil || e.Rule.ID != "913100" || e.Rule.Description == "" ||
			!strings.Contains(resp.body, "Reason: Security scanner in REQUEST_HEADERS:User-Agent, OWASP CRS rule 913100 ("+e.Rule.Description+"); anomaly score ") ||
			!strings.HasPrefix(e.Message, "Blocked: Security scanner in REQUEST_HEADERS:User-Agent, OWASP CRS rule 913100") ||
			!strings.HasSuffix(e.Message, `; matched "sqlmap".`) {
			t.Errorf("CRS: status %d, rule %+v, message %q\n%s", resp.StatusCode, e.Rule, e.Message, resp.body)
		}
		w.waitLog(t, `msg="security event"`, "reason=crs", "rule=913100", "category=reputation-scanner", "location=REQUEST_HEADERS", "field=User-Agent")

		// Requests over a rate limit are not described to the client.
		w2 := startWAF(t, wafOptions{args: []string{"-block-details", "-rate-limit", "1/1m"}})
		c2 := w2.client(t, browserHeaders)
		c2.get("/")
		if resp := c2.get("/"); resp.StatusCode != http.StatusTooManyRequests || strings.Contains(resp.body, "Reason:") {
			t.Errorf("rate limit: status %d\n%s", resp.StatusCode, resp.body)
		}
	})
}
