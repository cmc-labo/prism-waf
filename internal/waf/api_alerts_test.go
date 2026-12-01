package waf

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cmc-labo/prism-waf/internal/alert"
	"github.com/cmc-labo/prism-waf/internal/audit"
)

func TestAPIAlerts(t *testing.T) {
	for _, mode := range []Mode{ModeBlock, ModeDetect} {
		t.Run(string(mode), func(t *testing.T) {
			alerts := &alertRecorder{}
			monitor, err := alert.New(alert.Config{
				Kind:     alert.KindAPI,
				Requests: alert.Threshold{Count: 4, Window: time.Minute},
				Client:   alert.Threshold{Count: 2, Window: time.Minute},
				Notifier: alerts,
				Logger:   slog.New(slog.DiscardHandler),
			})
			if err != nil {
				t.Fatal(err)
			}
			tp, _ := ParseTrustedProxies("10.0.0.0/8")
			h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), Config{
				Inspector:      mustInspector(t, 0),
				GraphQL:        graphqlGuard(t),
				APIAlerts:      monitor,
				Mode:           mode,
				Audit:          audit.New(io.Discard),
				TrustedProxies: tp,
			})
			serve := func(client string, r *http.Request) int {
				r.RemoteAddr = "10.0.0.5:4321"
				r.Header.Set("X-Forwarded-For", client)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				return rec.Code
			}
			reflection := func() *http.Request {
				r := httptest.NewRequest("POST", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", bytes.NewReader(grpcFrame(1, "x")))
				r.Header.Set("Content-Type", "application/grpc")
				return r
			}

			// Not counted: a valid query, and an attack in an argument,
			// which is a signature match, not an API violation.
			serve("203.0.113.7", graphqlRequest("{ a { b } }"))
			serve("203.0.113.7", graphqlRequest(`{ user(name: "admin'--") { id } }`))
			if len(alerts.events) != 0 {
				t.Fatalf("alerts before any violation: %+v", alerts.events)
			}

			// Two addresses of one IPv6 /64 count as one client.
			serve("2001:db8:1:2::1", graphqlRequest("query Deep { a { b { c } } }"))
			serve("2001:db8:1:2::2", reflection())
			if len(alerts.events) != 1 || alerts.events[0].Event != alert.EventAPIClient || alerts.events[0].Client != "2001:db8:1:2::/64" ||
				fmt.Sprint(alerts.events[0].TopRules) != "[{graphql: depth 1} {grpc: reflection 1}]" {
				t.Fatalf("client alert = %+v", alerts.events)
			}

			serve("203.0.113.7", graphqlRequest("query Deep { a { b { c } } }"))
			serve("198.51.100.4", graphqlRequest("query Deep { a { b { c } } }"))
			if len(alerts.events) != 2 || alerts.events[1].Event != alert.EventAPIRequests || alerts.events[1].Count != 4 ||
				fmt.Sprint(alerts.events[1].TopRules) != "[{graphql: depth 3} {grpc: reflection 1}]" {
				t.Errorf("requests alert = %+v", alerts.events)
			}
		})
	}
}

func TestAlertClient(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.7":            "203.0.113.7/32",
		"::ffff:203.0.113.7":     "203.0.113.7/32",
		"2001:db8:1:2:3:4:5:6":   "2001:db8:1:2::/64",
		"/var/run/prismwaf.sock": "invalid Prefix",
	} {
		if got := alertClient(ip).String(); got != want {
			t.Errorf("alertClient(%q) = %s, want %s", ip, got, want)
		}
	}
}
