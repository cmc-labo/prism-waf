package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmc-labo/prism-waf/internal/bot"
	"github.com/cmc-labo/prism-waf/internal/graphql"
	"github.com/cmc-labo/prism-waf/internal/tlsutil"
)

func TestConfigValidate(t *testing.T) {
	https := func(c config) config {
		c.tlsCerts, c.tlsKeys = stringList{"c.pem"}, stringList{"k.pem"}
		return c
	}
	year := 365 * 24 * time.Hour
	tests := []struct {
		name    string
		cfg     config
		wantErr bool
	}{
		{"plain HTTP", config{}, false},
		{"HTTPS", https(config{}), false},
		{"HTTPS with redirect", https(config{httpRedirect: ":80"}), false},
		{"SNI certificates", config{tlsCerts: stringList{"a.pem", "b.pem"}, tlsKeys: stringList{"a.key", "b.key"}}, false},
		{"cert without key", config{tlsCerts: stringList{"c.pem"}}, true},
		{"key without cert", config{tlsKeys: stringList{"k.pem"}}, true},
		{"fewer keys than certs", config{tlsCerts: stringList{"a.pem", "b.pem"}, tlsKeys: stringList{"a.key"}}, true},
		{"redirect without TLS", config{httpRedirect: ":80"}, true},

		{"ACME", config{acmeDomains: "example.com", acmeCache: "/var/cache/prismwaf"}, false},
		{"ACME with redirect", config{acmeDomains: "example.com", acmeCache: "c", httpRedirect: ":80"}, false},
		{"ACME without cache", config{acmeDomains: "example.com"}, true},
		{"ACME and certificate files", https(config{acmeDomains: "example.com", acmeCache: "c"}), true},
		{"ACME email without domains", config{acmeEmail: "admin@example.com"}, true},
		{"ACME webhook", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyWebhook: "https://hooks.example.com/x", acmeNotifyFormat: "slack"}, false},
		{"ACME command", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyCommand: "mail admin", acmeNotifyFormat: "json"}, false},
		{"ACME notification test", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyCommand: "true", acmeNotifyTest: true}, false},
		{"ACME notification test without target", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyTest: true}, true},
		{"ACME invalid webhook", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyWebhook: "hooks.example.com/x"}, true},
		{"ACME invalid webhook format", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyWebhook: "https://hooks.example.com/x", acmeNotifyFormat: "teams"}, true},
		{"notifications without ACME", config{acmeNotifyWebhook: "https://hooks.example.com/x"}, true},
		{"ACME webhook format without webhook", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyCommand: "true", acmeNotifyFormat: "slack", setFlags: []string{"acme-notify-webhook-format"}}, true},
		{"rate limit alerts", config{rateLimit: "300/1m", alertRequests: "1000/5m", alertClients: "50/5m", alertClient: "300/5m", alertWebhook: "https://hooks.example.com/x", alertFormat: "slack"}, false},
		{"rate limit alerts in the log only", config{rateLimitPaths: stringList{"POST /login=5/1m"}, alertClient: "20/10m"}, false},
		{"rate limit alerts without rate limits", config{alertRequests: "1000/5m"}, true},
		{"invalid rate limit alert threshold", config{rateLimit: "300/1m", alertClients: "50"}, true},
		{"too many clients for an alert", config{rateLimit: "300/1m", alertClients: "10001/5m"}, true},
		{"alert target without threshold", config{rateLimit: "300/1m", alertCommand: "true"}, true},
		{"alert test without threshold", config{alertCommand: "true", alertTest: true}, false},
		{"alert test without target", config{alertTest: true}, true},
		{"bot alerts", config{botProtection: true, alertBotRequests: "500/5m", alertBotClients: "100/5m", alertBotClient: "200/5m", alertCommand: "true"}, false},
		{"bot alerts in the log only", config{botProtection: true, alertBotClient: "200/5m"}, false},
		{"bot alerts without bot protection", config{alertBotRequests: "500/5m"}, true},
		{"invalid bot alert threshold", config{botProtection: true, alertBotClients: "100"}, true},
		{"too many clients for a bot alert", config{botProtection: true, alertBotClients: "10001/5m"}, true},
		{"cache", config{cache: true, cacheSize: "256MB", cacheMaxObject: "10MB", cachePaths: stringList{"/static/*"}, cacheAdminListen: "127.0.0.1:9091"}, false},
		{"cache option without -cache", config{cacheSize: "1GB", setFlags: []string{"cache-size"}}, true},
		{"cache admin without -cache", config{cacheAdminListen: "127.0.0.1:9091", setFlags: []string{"cache-admin-listen"}}, true},
		{"invalid cache size", config{cache: true, cacheSize: "lots", cacheMaxObject: "10MB"}, true},
		{"zero cache size", config{cache: true, cacheSize: "0", cacheMaxObject: "10MB"}, true},
		{"cached object larger than the cache", config{cache: true, cacheSize: "1MB", cacheMaxObject: "2MB"}, true},
		{"cache stale and compress", config{cache: true, cacheSize: "256MB", cacheMaxObject: "10MB", cacheStaleWhileRevalidate: time.Minute, cacheStaleIfError: time.Hour, cacheCompress: true}, false},
		{"negative cache stale", config{cache: true, cacheSize: "256MB", cacheMaxObject: "10MB", cacheStaleIfError: -time.Second}, true},
		{"cache compress without -cache", config{cacheCompress: true, setFlags: []string{"cache-compress"}}, true},
		{"relative cache path", config{cache: true, cacheSize: "256MB", cacheMaxObject: "10MB", cachePaths: stringList{"static/*"}}, true},
		{"API alerts with OpenAPI", config{openAPI: "api.yaml", alertAPIRequests: "200/5m", alertAPIClients: "20/5m", alertAPIClient: "50/5m", alertCommand: "true"}, false},
		{"API alerts with GraphQL in the log only", gql(config{graphqlPaths: stringList{"/graphql"}, alertAPIClient: "50/5m"}), false},
		{"API alerts with gRPC", config{grpcDescriptors: stringList{"api.pb"}, alertAPIRequests: "200/5m"}, false},
		{"API alerts without API protection", config{alertAPIRequests: "200/5m"}, true},
		{"invalid API alert threshold", config{openAPI: "api.yaml", alertAPIClient: "50"}, true},
		{"too many clients for an API alert", config{openAPI: "api.yaml", alertAPIClients: "10001/5m"}, true},
		{"alert target with only API alerts", config{openAPI: "api.yaml", alertAPIClient: "50/5m", alertWebhook: "https://hooks.example.com/x"}, false},
		{"invalid alert webhook", config{rateLimit: "300/1m", alertClient: "20/1m", alertWebhook: "hooks.example.com"}, true},
		{"alert webhook format without webhook", config{rateLimit: "300/1m", alertClient: "20/1m", alertCommand: "true", setFlags: []string{"alert-webhook-format"}}, true},
		{"alert notification rate limit without target", config{rateLimit: "300/1m", alertClient: "20/1m", alertNotifyRateLimit: "off", setFlags: []string{"alert-notify-rate-limit"}}, true},
		{"invalid alert notification rate limit", config{rateLimit: "300/1m", alertClient: "20/1m", alertCommand: "true", alertNotifyRateLimit: "5"}, true},
		{"ACME notification limits", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyCommand: "true", acmeNotifyRepeat: 6 * time.Hour, acmeNotifyRateLimit: "5/30m"}, false},
		{"ACME notifications without limits", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyCommand: "true", acmeNotifyRateLimit: "off"}, false},
		{"ACME invalid notification rate limit", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyCommand: "true", acmeNotifyRateLimit: "10"}, true},
		{"ACME negative notification repeat", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyCommand: "true", acmeNotifyRepeat: -time.Hour}, true},
		{"ACME notification repeat without target", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyRepeat: time.Hour, setFlags: []string{"acme-notify-repeat"}}, true},
		{"ACME notification rate limit without target", config{acmeDomains: "example.com", acmeCache: "c", acmeNotifyRateLimit: "off", setFlags: []string{"acme-notify-rate-limit"}}, true},

		{"HSTS", https(config{hsts: tlsutil.HSTSPolicy{MaxAge: year}}), false},
		{"HSTS preload", https(config{hsts: tlsutil.HSTSPolicy{MaxAge: year, IncludeSubdomains: true, Preload: true}}), false},
		{"HSTS without TLS", config{hsts: tlsutil.HSTSPolicy{MaxAge: year}}, true},
		{"HSTS preload too short", https(config{hsts: tlsutil.HSTSPolicy{MaxAge: time.Hour, IncludeSubdomains: true, Preload: true}}), true},
		{"HSTS subdomains without max-age", https(config{hsts: tlsutil.HSTSPolicy{IncludeSubdomains: true}}), true},

		{"client CA", https(config{clientCA: "ca.pem"}), false},
		{"client CA optional", https(config{clientCA: "ca.pem", clientAuth: "optional"}), false},
		{"client CA without TLS", config{clientCA: "ca.pem"}, true},
		{"client auth without CA", https(config{clientAuth: "require"}), true},
		{"invalid client auth", https(config{clientCA: "ca.pem", clientAuth: "maybe"}), true},

		{"crs", config{engine: "crs"}, false},
		{"both engines with exclusions", config{engine: "both", crsAfter: stringList{"x.conf"}}, false},
		{"invalid engine", config{engine: "modsecurity"}, true},
		{"crs rules without crs", config{crsBefore: stringList{"x.conf"}}, true},

		{"rate limit", config{rateLimit: "300/1m", rateLimitPaths: stringList{"POST /login=5/1m"}, rateLimitExempt: "10.0.0.0/8"}, false},
		{"path rate limit only", config{rateLimitPaths: stringList{"/api/*=100/1m"}}, false},
		{"invalid rate limit", config{rateLimit: "300"}, true},
		{"invalid path rate limit", config{rateLimitPaths: stringList{"login=5/1m"}}, true},
		{"invalid rate limit exemption", config{rateLimit: "300/1m", rateLimitExempt: "office"}, true},
		{"rate limit exemption without limits", config{rateLimitExempt: "10.0.0.0/8"}, true},
		{"negative max clients", config{rateLimit: "300/1m", rateLimitMaxClients: -1}, true},
		{"failure limit", config{failureLimits: stringList{"POST /login=5/15m", "POST /redeem=10/1h 4xx"}}, false},
		{"enumeration limit", config{enumerationLimits: stringList{"GET /api/orders/{id}=100/1h"}}, false},
		{"exemption with failure limit only", config{failureLimits: stringList{"POST /login=5/15m"}, rateLimitExempt: "10.0.0.0/8"}, false},
		{"invalid failure limit", config{failureLimits: stringList{"POST /login=5/15m 99"}}, true},
		{"invalid enumeration limit", config{enumerationLimits: stringList{"GET /api/orders=100/1h"}}, true},
		{"dos limits", config{maxConns: 10000, maxConnsPerIP: 100, maxRequests: 1000, maxClientRequests: 20, ban: "100/1m", banDuration: time.Minute, rateLimitExempt: "10.0.0.0/8"}, false},
		{"exemption with connection limit only", config{maxConnsPerIP: 100, rateLimitExempt: "10.0.0.0/8"}, false},
		{"negative connection limit", config{maxConnsPerIP: -1}, true},
		{"negative body rate", config{bodyMinRate: -1}, true},
		{"negative timeout", config{readHeaderTimeout: -time.Second}, true},
		{"invalid ban", config{ban: "100", banDuration: time.Minute}, true},
		{"ban without duration", config{ban: "100/1m"}, true},
		{"ban duration without ban", config{banDuration: time.Minute, setFlags: []string{"ban-duration"}}, true},
		{"jails", config{ban: "100/1m", banJails: stringList{"attacks:signature,crs=5/10m for 1h", "bots:bot=50/1m"}, banDuration: time.Minute,
			banMaxDuration: 24 * time.Hour, banState: "bans.json", banAdminListen: "127.0.0.1:0", rateLimitExempt: "10.0.0.0/8"}, false},
		{"jail alone", config{banJails: stringList{"attacks:signature=5/10m"}, banDuration: time.Minute}, false},
		{"invalid jail", config{banJails: stringList{"attacks:signature"}, banDuration: time.Minute}, true},
		{"jail named like -ban", config{ban: "100/1m", banJails: stringList{"default:bot=5/1m"}, banDuration: time.Minute}, true},
		{"jail longer than the maximum", config{banJails: stringList{"a=5/1m for 2h"}, banDuration: time.Minute, banMaxDuration: time.Hour}, true},
		{"negative maximum", config{ban: "100/1m", banDuration: time.Minute, banMaxDuration: -time.Hour}, true},
		{"state without bans", config{banState: "bans.json", setFlags: []string{"ban-state"}}, true},

		{"geo lookup only", config{geoDB: "country.mmdb"}, false},
		{"geo allow", config{geoDB: "country.mmdb", geoAllow: "jp, US,XX", geoExempt: "198.51.100.0/24"}, false},
		{"geo block", config{geoDB: "country.mmdb", geoBlock: "CN,RU"}, false},
		{"geo allow without database", config{geoAllow: "JP"}, true},
		{"geo exempt without database", config{geoExempt: "10.0.0.0/8"}, true},
		{"geo allow and block", config{geoDB: "country.mmdb", geoAllow: "JP", geoBlock: "CN"}, true},
		{"geo exempt without countries", config{geoDB: "country.mmdb", geoExempt: "10.0.0.0/8"}, true},
		{"invalid geo country", config{geoDB: "country.mmdb", geoBlock: "UK"}, true},
		{"invalid geo allowed country", config{geoDB: "country.mmdb", geoAllow: "Japan"}, true},
		{"invalid geo exemption", config{geoDB: "country.mmdb", geoBlock: "CN", geoExempt: "office"}, true},

		{"bot protection", config{botProtection: true, botChallengeScore: 50, botDifficulty: 18, botClearanceTTL: time.Hour}, false},
		{"bot protection with paths", config{botProtection: true, botPaths: stringList{"/articles/*"}, botExemptPaths: stringList{"/api/*"}, botExempt: "10.0.0.0/8", botBlockScore: 90}, false},
		{"bot options without bot protection", config{botExemptPaths: stringList{"/api/*"}}, true},
		{"bot secret without bot protection", config{botSecretFile: "secret"}, true},
		{"invalid bot challenge score", config{botProtection: true, botChallengeScore: 101}, true},
		{"invalid bot block score", config{botProtection: true, botBlockScore: -1}, true},
		{"invalid bot difficulty", config{botProtection: true, botDifficulty: 64}, true},
		{"too short bot clearance", config{botProtection: true, botClearanceTTL: time.Second}, true},
		{"invalid bot path", config{botProtection: true, botPaths: stringList{"articles"}}, true},
		{"invalid bot exemption", config{botProtection: true, botExempt: "office"}, true},
		{"bot categories", config{botProtection: true, botVerify: true, botAllowCategories: "social,monitoring", botBlockCategories: "ai_crawler"}, false},
		{"unknown bot category", config{botProtection: true, botBlockCategories: "ai"}, true},
		{"bot category allowed and blocked", config{botProtection: true, botAllowCategories: "seo", botBlockCategories: "seo"}, true},
		{"bot difficulty without bot protection", config{botDifficulty: bot.DefaultDifficulty, setFlags: []string{"bot-difficulty"}}, true},
		{"bot verification without bot protection", config{botVerify: true, setFlags: []string{"bot-verify"}}, true},
		{"bot protection given on the command line", config{botProtection: true, setFlags: []string{"bot-protection", "listen"}}, false},
		{"bot CAPTCHA minimum score without CAPTCHA", config{botProtection: true, botCaptchaMinScore: 0.5, setFlags: []string{"bot-protection", "bot-captcha-min-score"}}, true},
		{"bot categories without bot protection", config{botBlockCategories: "ai_crawler"}, true},
		{"bot CAPTCHA", config{botProtection: true, botCaptcha: "turnstile", botCaptchaSiteKey: "0x4AAA", botCaptchaSecretFile: "s", botCaptchaScore: 70, botCaptchaMinScore: 0.5}, false},
		{"unknown bot CAPTCHA", config{botProtection: true, botCaptcha: "friendlycaptcha", botCaptchaSiteKey: "k", botCaptchaSecretFile: "s"}, true},
		{"bot CAPTCHA without keys", config{botProtection: true, botCaptcha: "hcaptcha"}, true},
		{"bot CAPTCHA keys without CAPTCHA", config{botProtection: true, botCaptchaSiteKey: "k"}, true},
		{"bot CAPTCHA score below challenge score", config{botProtection: true, botCaptcha: "turnstile", botCaptchaSiteKey: "k", botCaptchaSecretFile: "s", botCaptchaScore: 30}, true},
		{"bot CAPTCHA without bot protection", config{botCaptcha: "turnstile", botCaptchaSiteKey: "k", botCaptchaSecretFile: "s"}, true},

		{"GraphQL", gql(config{graphqlPaths: stringList{"/graphql", "/api/*"}, graphqlSchema: stringList{"s.graphql"}, graphqlIntrospection: true}), false},
		{"GraphQL options without path", config{graphqlIntrospection: true}, true},
		{"GraphQL limit without path", gql(config{setFlags: []string{"graphql-max-depth"}}), true},
		{"GraphQL schema without path", config{graphqlSchema: stringList{"s.graphql"}}, true},
		{"relative GraphQL path", gql(config{graphqlPaths: stringList{"graphql"}}), true},
		{"GraphQL path with method", gql(config{graphqlPaths: stringList{"POST /graphql"}}), true},
		{"zero GraphQL depth", config{graphqlPaths: stringList{"/graphql"}, graphqlMaxAliases: 1, graphqlMaxFields: 1, graphqlMaxBatch: 1}, true},
		{"negative GraphQL batch", config{graphqlPaths: stringList{"/graphql"}, graphqlMaxDepth: 1, graphqlMaxAliases: 1, graphqlMaxFields: 1, graphqlMaxBatch: -1}, true},

		{"least-conn", config{lbPolicy: "least-conn"}, false},
		{"invalid lb policy", config{lbPolicy: "random"}, true},
		{"negative fail timeout", config{failTimeout: -time.Second}, true},
		{"health check", config{healthPath: "/healthz", healthInterval: time.Second, healthTimeout: time.Second}, false},
		{"relative health check path", config{healthPath: "healthz", healthInterval: time.Second, healthTimeout: time.Second}, true},
		{"zero health check interval", config{healthPath: "/healthz", healthTimeout: time.Second}, true},
	}
	for _, tc := range tests {
		if err := tc.cfg.validate(); (err != nil) != tc.wantErr {
			t.Errorf("%s: validate() = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestReadBotSecret(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	os.WriteFile(good, []byte(strings.Repeat("k", bot.MinSecretLength)+"\n"), 0o600)
	short := filepath.Join(dir, "short")
	os.WriteFile(short, []byte("secret\n"), 0o600)
	if b, err := readBotSecret(good); err != nil || len(b) != bot.MinSecretLength {
		t.Errorf("good key: %q, %v", b, err)
	}
	if _, err := readBotSecret(short); err == nil {
		t.Error("short key accepted")
	}
	if _, err := readBotSecret(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
}

func TestStringListFlag(t *testing.T) {
	var l stringList
	l.Set("a.pem")
	l.Set("b.pem")
	if len(l) != 2 || l.String() != "a.pem,b.pem" {
		t.Errorf("stringList = %v", l)
	}
}

func TestSplitList(t *testing.T) {
	got := splitList(" example.com, ,www.example.com,")
	if len(got) != 2 || got[0] != "example.com" || got[1] != "www.example.com" {
		t.Errorf("splitList = %q", got)
	}
}

func TestBackendURLs(t *testing.T) {
	if got := (config{}).backendURLs(); len(got) != 1 || got[0] != defaultBackend {
		t.Errorf("default = %q", got)
	}
	c := config{backends: stringList{"http://a:1, http://b:2", "http://c:3"}}
	if got := c.backendURLs(); !slices.Equal(got, []string{"http://a:1", "http://b:2", "http://c:3"}) {
		t.Errorf("backendURLs = %q", got)
	}
}

// gql sets the GraphQL limits to their defaults, as the flags do.
func gql(c config) config {
	c.graphqlMaxDepth = graphql.DefaultMaxDepth
	c.graphqlMaxAliases = graphql.DefaultMaxAliases
	c.graphqlMaxFields = graphql.DefaultMaxFields
	c.graphqlMaxBatch = graphql.DefaultMaxBatch
	return c
}

func TestACMENotifyRepeatInterval(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		tlsutil.DefaultNotifyRepeat: tlsutil.DefaultNotifyRepeat,
		6 * time.Hour:               6 * time.Hour,
		0:                           -1, // never, not the default
	} {
		if got := (config{acmeNotifyRepeat: in}).acmeNotifyRepeatInterval(); got != want {
			t.Errorf("-acme-notify-repeat %v: %v, want %v", in, got, want)
		}
	}
}
