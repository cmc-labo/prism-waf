//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestRateLimitAlerts makes two clients exceed a rate limit: each client,
// the number of clients and the number of rejected requests are alerted
// once at the webhook and from the command, and resolved after a quiet
// window.
func TestRateLimitAlerts(t *testing.T) {
	hook, cmd := startWebhook(t), newCommand(t)
	w := startWAF(t, wafOptions{args: []string{
		"-trusted-proxies", "127.0.0.1",
		"-rate-limit", "2/1m",
		"-alert-rate-limited-requests", "6/4s",
		"-alert-rate-limited-clients", "2/4s",
		"-alert-rate-limited-client", "3/4s",
		"-alert-webhook", hook.URL, "-alert-command", cmd.line,
	}})
	w.waitLog(t, "rate limit alerts enabled", "requests=6/4s", "clients=2/4s", "client=3/4s", "rate_limit=10/1h")
	c := w.client(t, nil)
	for _, ip := range []string{"203.0.113.7", "198.51.100.4"} {
		for i := range 5 {
			r := c.get("/", "X-Forwarded-For", ip)
			if want := map[bool]int{true: http.StatusOK, false: http.StatusTooManyRequests}[i < 2]; r.StatusCode != want {
				t.Fatalf("%s request %d: status %d, want %d", ip, i+1, r.StatusCode, want)
			}
		}
	}

	got := cmd.wait(t, 4, 10*time.Second)
	gotHook := hook.wait(t, 4, 5*time.Second)
	var events []string
	for i, n := range got {
		events = append(events, n.Event+" "+n.Client)
		checkEvent(t, n, n.Event, "warning")
		checkEvent(t, gotHook[i], n.Event, "warning")
		if gotHook[i].Message != n.Message {
			t.Errorf("webhook %q, command %q", gotHook[i].Message, n.Message)
		}
	}
	if strings.Join(events, ",") != "rate_limited_client 203.0.113.7,rate_limited_clients ,rate_limited_requests ,rate_limited_client 198.51.100.4" {
		t.Fatalf("events %v", events)
	}
	if n := got[0]; n.Metric != "client" || n.Count != 3 || n.Threshold != 3 || n.Window != "4s" || len(n.TopRules) != 1 || n.TopRules[0].Name != "2/1m" ||
		!strings.HasPrefix(n.Message, "Client 203.0.113.7 was rate limited 3 times within ") || !strings.HasSuffix(n.Message, "(alert threshold: 3 per 4s). Rules: 2/1m (3).") ||
		n.env["PRISMWAF_CLIENT"] != "203.0.113.7" || n.env["PRISMWAF_COUNT"] != "3" || n.env["PRISMWAF_THRESHOLD"] != "3" || n.env["PRISMWAF_METRIC"] != "client" {
		t.Errorf("client alert %+v", n)
	}
	// Clients with the same count are listed by address.
	if n := got[2]; n.Count != 6 || len(n.TopClients) != 2 || n.TopClients[0].Name != "198.51.100.4" || n.TopClients[0].Count != 3 ||
		n.Message != "Rate limits rejected 6 requests within less than a second (alert threshold: 6 per 4s). Top clients: 198.51.100.4 (3), 203.0.113.7 (3). Rules: 2/1m (6)." {
		t.Errorf("requests alert %+v", n)
	}
	w.waitLog(t, "level=WARN", `msg="rate limit alert"`, "event=rate_limited_client", "client=198.51.100.4", "count=3")

	// Resolved by a window without rejected requests.
	got = cmd.wait(t, 6, 15*time.Second)
	for _, n := range got[4:] {
		checkEvent(t, n, "rate_limit_alert_resolved", "info")
	}
	if got[4].Metric != "requests" || !strings.HasSuffix(got[4].Message, ": 6 requests rejected in total, at most 6 per window.") ||
		got[5].Metric != "clients" || !strings.HasSuffix(got[5].Message, ": at most 2 clients per window.") {
		t.Errorf("resolved %+v", got[4:])
	}
	w.waitLog(t, "level=INFO", `msg="rate limit alert resolved"`, "metric=client", "client=203.0.113.7")
	time.Sleep(5 * time.Second)
	if n := len(cmd.received(t)) + len(hook.received()); n != 12 {
		t.Errorf("%d notifications, want 12", n)
	}
}

// TestRateLimitAlertFlags checks -alert-test and invalid alert options.
func TestRateLimitAlertFlags(t *testing.T) {
	cmd := newCommand(t)
	out, err := runWAF(t, "-alert-command", cmd.line, "-alert-test")
	if err != nil {
		t.Fatalf("-alert-test: %v\n%s", err, out)
	}
	got := cmd.received(t)
	if len(got) != 1 || got[0].Event != "test" || !strings.HasPrefix(got[0].Message, "Test alert: ") {
		t.Errorf("received %+v", got)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-alert-rate-limited-client", "10/1m"}, "-alert-rate-limited-* options require -rate-limit or -rate-limit-path"},
		{[]string{"-rate-limit", "10/1m", "-alert-rate-limited-requests", "many"}, "invalid -alert-rate-limited-requests"},
		{[]string{"-rate-limit", "10/1m", "-alert-webhook", "http://127.0.0.1:1/x"}, "-alert-webhook and -alert-command require an -alert-rate-limited-*, -alert-bot-* or -alert-api-* threshold"},
		{[]string{"-alert-bot-client", "10/1m"}, "-alert-bot-* options require -bot-protection"},
		{[]string{"-bot-protection", "-alert-bot-requests", "many"}, "invalid -alert-bot-requests"},
		{[]string{"-alert-api-client", "10/1m"}, "-alert-api-* options require -openapi, -graphql-path or -grpc-descriptor"},
		{[]string{"-graphql-path", "/graphql", "-alert-api-requests", "many"}, "invalid -alert-api-requests"},
		{[]string{"-rate-limit", "10/1m", "-alert-rate-limited-client", "10/1m", "-alert-notify-rate-limit", "off"}, "-alert-notify-rate-limit requires -alert-webhook or -alert-command"},
	} {
		out, err := runWAF(t, tc.args...)
		if err == nil || !strings.Contains(out, tc.want) {
			t.Errorf("%q: %v, output %s", tc.args, err, out)
		}
	}
}

// TestBotAlerts makes two clients that look automated hit bot protection:
// one is challenged, the other blocked by its score. Each client, the
// number of clients and the number of challenged or blocked requests are
// alerted once at the webhook and from the command, and resolved after a
// quiet window; browsers do not count.
func TestBotAlerts(t *testing.T) {
	hook, cmd := startWebhook(t), newCommand(t)
	w := startWAF(t, wafOptions{args: []string{
		"-trusted-proxies", "127.0.0.1",
		"-bot-protection", "-bot-block-score", "80",
		"-alert-bot-requests", "6/4s",
		"-alert-bot-clients", "2/4s",
		"-alert-bot-client", "3/4s",
		"-alert-webhook", hook.URL, "-alert-command", cmd.line,
	}})
	w.waitLog(t, "bot alerts enabled", "requests=6/4s", "clients=2/4s", "client=3/4s", "rate_limit=10/1h")
	browser := w.client(t, xff(browserHeaders, "198.51.100.9"))
	automated := w.client(t, curl("203.0.113.7"))
	fake := w.client(t, xff(map[string]string{"User-Agent": chromeUA}, "198.51.100.4"))
	for range 3 {
		if r := browser.get("/"); r.StatusCode != http.StatusOK {
			t.Fatalf("browser: status %d", r.StatusCode)
		}
	}
	for range 3 {
		// curl: challenged.
		if r := automated.get("/"); r.StatusCode != http.StatusForbidden {
			t.Fatalf("curl: status %d", r.StatusCode)
		}
	}
	for range 3 {
		// A browser User-Agent without a browser's headers: blocked.
		if r := fake.get("/"); r.StatusCode != http.StatusForbidden {
			t.Fatalf("fake browser: status %d", r.StatusCode)
		}
	}

	got := cmd.wait(t, 4, 10*time.Second)
	gotHook := hook.wait(t, 4, 5*time.Second)
	var events []string
	for i, n := range got {
		events = append(events, n.Event+" "+n.Client)
		checkEvent(t, n, n.Event, "warning")
		checkEvent(t, gotHook[i], n.Event, "warning")
		if gotHook[i].Message != n.Message {
			t.Errorf("webhook %q, command %q", gotHook[i].Message, n.Message)
		}
	}
	if strings.Join(events, ",") != "bot_challenged_client 203.0.113.7,bot_challenged_clients ,bot_challenged_requests ,bot_challenged_client 198.51.100.4" {
		t.Fatalf("events %v", events)
	}
	if n := got[0]; n.Metric != "client" || n.Count != 3 || len(n.TopRules) != 1 || n.TopRules[0].Name != "challenge: automation" ||
		!strings.HasPrefix(n.Message, "Client 203.0.113.7 was challenged or blocked by bot protection 3 times within ") ||
		!strings.HasSuffix(n.Message, "(alert threshold: 3 per 4s). Causes: challenge: automation (3).") || n.env["PRISMWAF_CLIENT"] != "203.0.113.7" {
		t.Errorf("client alert %+v", n)
	}
	if n := got[2]; n.Metric != "requests" || n.Count != 6 ||
		n.Message != "Bot protection challenged or blocked 6 requests within less than a second (alert threshold: 6 per 4s). Top clients: 198.51.100.4 (3), 203.0.113.7 (3). Causes: block: browser (3), challenge: automation (3)." {
		t.Errorf("requests alert %+v", n)
	}
	w.waitLog(t, "level=WARN", `msg="bot alert"`, "event=bot_challenged_client", "count=3")

	// Resolved by a window without challenges or blocks.
	got = cmd.wait(t, 6, 15*time.Second)
	for _, n := range got[4:] {
		checkEvent(t, n, "bot_alert_resolved", "info")
	}
	w.waitLog(t, "level=INFO", `msg="bot alert resolved"`, "metric=client")
}

// TestAPIAlerts makes two clients send GraphQL queries that API protection
// rejects. Each client, the number of clients and the number of rejected
// requests are alerted once at the webhook and from the command, and
// resolved after a quiet window. Valid queries and attacks in arguments,
// which are signature matches, do not count.
func TestAPIAlerts(t *testing.T) {
	hook, cmd := startWebhook(t), newCommand(t)
	w := startWAF(t, wafOptions{args: []string{
		"-trusted-proxies", "127.0.0.1",
		"-graphql-path", "/graphql", "-graphql-max-depth", "2",
		"-alert-api-requests", "6/4s",
		"-alert-api-clients", "2/4s",
		"-alert-api-client", "3/4s",
		"-alert-webhook", hook.URL, "-alert-command", cmd.line,
	}})
	w.waitLog(t, "API alerts enabled", "requests=6/4s", "clients=2/4s", "client=3/4s", "rate_limit=10/1h")
	post := func(c *client, query string) response {
		return c.send("POST", "/graphql", "application/json", graphqlBody(query))
	}
	first := w.client(t, xff(nil, "203.0.113.7"))
	second := w.client(t, xff(nil, "198.51.100.4"))
	if r := post(first, "{ products { name } }"); r.StatusCode != http.StatusOK {
		t.Fatalf("valid query: status %d", r.StatusCode)
	}
	if r := post(first, `{ user(name: "admin'--") { id } }`); r.StatusCode != http.StatusForbidden {
		t.Fatalf("attack in an argument: status %d", r.StatusCode)
	}
	for _, c := range []*client{first, second} {
		for _, q := range []string{
			"query Deep { a { b { c } } }",
			"{ __schema { description } }",
			"query Deep { a { b { c } } }",
		} {
			if r := post(c, q); r.StatusCode != http.StatusForbidden {
				t.Fatalf("%s: status %d", q, r.StatusCode)
			}
		}
	}

	got := cmd.wait(t, 4, 10*time.Second)
	gotHook := hook.wait(t, 4, 5*time.Second)
	var events []string
	for i, n := range got {
		events = append(events, n.Event+" "+n.Client)
		checkEvent(t, n, n.Event, "warning")
		checkEvent(t, gotHook[i], n.Event, "warning")
		if gotHook[i].Message != n.Message {
			t.Errorf("webhook %q, command %q", gotHook[i].Message, n.Message)
		}
	}
	if strings.Join(events, ",") != "api_violation_client 203.0.113.7,api_violation_clients ,api_violation_requests ,api_violation_client 198.51.100.4" {
		t.Fatalf("events %v", events)
	}
	if n := got[0]; n.Metric != "client" || n.Count != 3 ||
		!strings.HasPrefix(n.Message, "Client 203.0.113.7 was rejected by API protection 3 times within ") ||
		!strings.HasSuffix(n.Message, "(alert threshold: 3 per 4s). Violations: graphql: depth (2), graphql: introspection (1).") ||
		n.env["PRISMWAF_CLIENT"] != "203.0.113.7" {
		t.Errorf("client alert %+v", n)
	}
	if n := got[2]; n.Metric != "requests" || n.Count != 6 || !strings.HasPrefix(n.Message, "API protection rejected 6 requests within ") ||
		!strings.HasSuffix(n.Message, "(alert threshold: 6 per 4s). Top clients: 198.51.100.4 (3), 203.0.113.7 (3). Violations: graphql: depth (4), graphql: introspection (2).") {
		t.Errorf("requests alert %+v", n)
	}
	w.waitLog(t, "level=WARN", `msg="API alert"`, "event=api_violation_client", "count=3")

	// Resolved by a window without rejected requests.
	got = cmd.wait(t, 6, 15*time.Second)
	for _, n := range got[4:] {
		checkEvent(t, n, "api_alert_resolved", "info")
	}
	w.waitLog(t, "level=INFO", `msg="API alert resolved"`, "metric=client")
}
