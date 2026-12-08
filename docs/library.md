# Go library guide

The package [`prismwaf`](../prismwaf/prismwaf.go) puts PrismWAF's
inspection, rate limiting, geo filtering and bot protection into a Go
program as `net/http` middleware. No second process and no proxy hop: the
same rules as the `prismwaf` command, the same responses, the same
`X-Prismwaf-*` headers and the same audit log.

```sh
go get github.com/cmc-labo/prism-waf/prismwaf
```

- [Quick start](#quick-start)
- [With routers](#with-routers)
- [Rolling it out](#rolling-it-out)
- [Recipes](#recipes)
- [Geo filtering and bot protection](#geo-filtering-and-bot-protection)
- [Testing your application](#testing-your-application)
- [Production checklist](#production-checklist)
- [Library or proxy](#library-or-proxy)
- [Reference](#reference)

## Quick start

```go
package main

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/cmc-labo/prism-waf/prismwaf"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /search", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "results for %q\n", r.URL.Query().Get("q"))
	})

	waf, err := prismwaf.New(prismwaf.Options{
		RateLimit:      "300/1m",                     // per client
		RateLimitPaths: []string{"POST /login=5/1m"}, // per client and path
	})
	if err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Addr:              ":8080",
		Handler:           waf.Middleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Fatal(srv.ListenAndServe())
}
```

```sh
curl 'http://localhost:8080/search?q=shoes'          # 200 results for "shoes"
curl "http://localhost:8080/search?q=1'+OR+'1'='1"   # 403 Forbidden, Event ID: ...
```

The blocked request is written to standard output as an
[audit event](audit-log.md#audit-log). A complete program is in
[`examples/library`](../examples/library/main.go):

```sh
go run ./examples/library
WAF_MODE=detect go run ./examples/library   # log attacks, block nothing
```

## With routers

The middleware is a plain `func(http.Handler) http.Handler`, so it fits
any router. Wrapping the whole router is the simplest and also covers
requests that match no route:

```go
http.ListenAndServe(":8080", waf.Middleware(router)) // ServeMux, chi, gorilla/mux, gin, echo
```

As router middleware:

```go
// chi
r := chi.NewRouter()
r.Use(waf.Middleware)

// gorilla/mux
r := mux.NewRouter()
r.Use(waf.Middleware)

// echo
e := echo.New()
e.Use(echo.WrapMiddleware(waf.Middleware))
```

For gin, wrap the engine (`waf.Middleware(engine)`) instead of using
`engine.Use`: gin middleware has another signature.

chi and echo run their middleware for every request, also for paths
without a route. gorilla/mux runs it only for requests that match a route,
so requests to other paths are not inspected or rate limited. With
[bot protection](#geo-filtering-and-bot-protection), wrap the whole router
in any case: the challenge page posts its solution to
`/.prismwaf/challenge`, which the middleware must see.

## Rolling it out

New rules can block legitimate requests: a search for `select from`, a
comment with HTML, a JSON field that looks like a path. Start in detection
mode, where attacks are only logged:

1. **Detect.** `Mode: prismwaf.ModeDetect`, with the audit log in a file.
   Requests pass as before.
2. **Review.** Look at what would have been blocked, most frequent first:
   ```sh
   jq -r 'select(.action == "detect") | [.rule.id // .reason, .request.uri] | @tsv' audit.log | sort | uniq -c | sort -rn
   ```
   Fix false positives by leaving the path out of the middleware (see
   [Recipes](#recipes)), or for the CRS by choosing a lower
   `CRSParanoiaLevel`.
3. **Block.** Remove `Mode` (or set `ModeBlock`) once the remaining
   detections are real attacks.

Make the mode a setting, so that you can go back without a new build:

```go
waf, err := prismwaf.New(prismwaf.Options{
	Mode: prismwaf.Mode(os.Getenv("WAF_MODE")), // "" = block, "detect"; anything else is an error
})
```

Rate limits apply in both modes; in detection mode, requests over a limit
are logged and passed on as well.

## Recipes

**Behind a load balancer.** List it in `TrustedProxies`, or all clients
share the load balancer's rate limit, and audit events name it instead of
the client:

```go
prismwaf.Options{
	RateLimit:      "300/1m",
	TrustedProxies: []string{"10.0.0.0/8"}, // the load balancer's addresses
}
```

`X-Forwarded-For` is only used from these addresses; any client can send
it. See [`Example_trustedProxies`](../prismwaf/example_test.go).

**Leave out health checks and other paths.** Register them outside the
middleware:

```go
root := http.NewServeMux()
root.HandleFunc("/healthz", healthz)    // not inspected
root.Handle("/", waf.Middleware(app))   // everything else
```

**Protect only part of the application**, e.g. an API, or use stricter
settings for it, with another WAF. Each WAF has rate limits of its own:

```go
api, err := prismwaf.New(prismwaf.Options{Engine: prismwaf.EngineBoth, RateLimit: "100/1m"})
...
root.Handle("/api/", api.Middleware(apiHandler))
root.Handle("/", site.Middleware(siteHandler))
```

**Audit log in a file.** Payloads and headers may contain personal data,
so make the file readable only by the program. `AuditLog` may be any
`io.Writer`; writes are serialized, one event per `Write`:

```go
f, err := os.OpenFile("/var/log/app/audit.log", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
if err != nil {
	log.Fatal(err)
}
defer f.Close()
waf, err := prismwaf.New(prismwaf.Options{AuditLog: f})
```

A rotating writer (e.g. lumberjack) works too. To get the events in your
own log as well, set `Logger` and `LogEvents: true`; for only that, add
`AuditLog: io.Discard`.

**Help users report false positives.** The response to a blocked request
contains an event ID, which is also the `id` of the audit event. Tell
users to send it to you, then look it up:

```sh
jq 'select(.id == "a09a5cdef27be9cb")' audit.log
```

`BlockDetails: true` also shows the rule and the part of the request. It
helps while testing, but tells attackers what to change, so leave it off
in production.

**The CRS.** `Engine: prismwaf.EngineCRS` uses the OWASP Core Rule Set
instead of the built-in signatures, `EngineBoth` both. The CRS detects
more, at a higher cost per request and with more false positives at
higher paranoia levels; see [OWASP Core Rule Set](crs.md). `New` loads the
rules, so create the WAF once at startup.

## Geo filtering and bot protection

The [setup guide for geo filtering and bot protection](library-geo-bot.md)
walks through preparation, rollout, common configurations, tests and
troubleshooting; the program
[`examples/library-protections`](../examples/library-protections/main.go)
puts it together. In short:

`Options.Geo` and `Options.Bot` turn on the protections of the
[`-geo-*`](geo-filtering.md) and [`-bot-*`](bot-protection.md) flags. The
middleware then tells your handlers what it found out in request headers,
which clients cannot forge ([how](internal-headers.md)):

```go
waf, err := prismwaf.New(prismwaf.Options{
	Geo: &prismwaf.GeoOptions{
		DB:    "/var/lib/geoip/GeoLite2-Country.mmdb",
		Block: []string{"KP"}, // or Allow; neither: only look up countries
	},
	Bot: &prismwaf.BotOptions{
		Secret:          botKey, // 32+ bytes, the same on every instance
		BlockCategories: []string{"ai_crawler"},
	},
	TrustedProxies: []string{"10.0.0.0/8"},
})
...
func handler(w http.ResponseWriter, r *http.Request) {
	country := r.Header.Get(prismwaf.HeaderCountry)                 // "JP"; "XX" unknown; "" private address
	score, _ := strconv.Atoi(r.Header.Get(prismwaf.HeaderBotScore)) // 0 to 100
	verified := r.Header.Get(prismwaf.HeaderBotVerified) == "true"  // e.g. real Googlebot
	...
}
```

| Option | Header | Clients that are rejected |
|--------|--------|---------------------------|
| `Geo` | `HeaderCountry` (`X-Prismwaf-Country`) | Countries not in `Allow` or in `Block`: `403` |
| `Bot` | `HeaderBotScore`, `HeaderBotCategory`, `HeaderBotVerified` | From `ChallengeScore` (default 50): an HTML challenge page with `403`, which a browser solves in about a second and then gets a clearance cookie; from `BlockScore` or in `BlockCategories`: `403` |

Things to know:

- **Wrap the whole router**, so that the challenge's
  `POST /.prismwaf/challenge` reaches the middleware. Only browsers solve
  challenges: protect pages with `BotOptions.Paths` and leave APIs for
  other programs out, or exempt their clients with `Exempt`.
- **`Secret`**: without it, a random key is generated at startup, and
  every user is challenged again after a restart or when a load balancer
  sends them to another instance. Read it from a file or a secret store.
- **Search engines** that claim to be Googlebot, Bingbot and others are
  checked with DNS lookups, which need outgoing DNS. `DisableVerify`
  turns this off.
- **Behind a load balancer**, `TrustedProxies` is needed for the right
  country and for clearance cookies, which are bound to the client's
  address.
- **The database** is read once by `New`. Create a new WAF (e.g. at a
  restart) to use an updated file; the proxy reloads it by itself.
- In `ModeDetect`, nobody is challenged or blocked, but the headers are
  set and likely bots are logged with `"reason": "bot"`.
- Not yet in the library: CAPTCHAs, and alerts for bots and countries.

`curl -A 'Mozilla/5.0' ...` alone is challenged, since it lacks the other
headers of a browser. Test with a browser, or in detection mode.

## Testing your application

The middleware is an ordinary handler, so `net/http/httptest` tests it
without a network:

```go
func TestSearchBlocksSQLInjection(t *testing.T) {
	waf, err := prismwaf.New(prismwaf.Options{AuditLog: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	h := waf.Middleware(newRouter())

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/search?q=1'+OR+'1'='1", nil))
	if rec.Code != http.StatusForbidden {
		t.Errorf("got %d, want 403", rec.Code)
	}
}
```

Write the audit log to a `bytes.Buffer` to check which rule matched, as
[`Example_detectMode`](../prismwaf/example_test.go) does. A useful test is
the opposite one: send the legitimate inputs of your application (a
product search, a rich text comment, a typical JSON body) and expect no
event, so that a false positive shows up in CI and not in production.

## Production checklist

- [ ] One WAF per set of handlers, created at startup (not per request).
- [ ] `TrustedProxies` set to your load balancer, if there is one.
- [ ] `http.Server` with `ReadHeaderTimeout` and `MaxHeaderBytes: 64 << 10`.
      The query string is inspected like the body, but only the server
      limits it.
- [ ] `MaxBodySize` at least as large as the largest legitimate request
      body, e.g. uploads; larger bodies get `413`. Uploads can be routed
      around the middleware instead.
- [ ] Audit log in a file with mode `0600`, or `io.Discard` if `Logger`
      with `LogEvents` covers it.
- [ ] A detection period before blocking, as above.
- [ ] `BlockDetails` off.
- [ ] No own headers starting with `X-Prismwaf-`: the middleware removes
      them from requests ([why](internal-headers.md#in-the-go-library)).
- [ ] With `Bot`: a `Secret` shared by all instances, and the whole
      router wrapped.

## Library or proxy

| | Library | Proxy or sidecar |
|-|---------|------------------|
| Built-in signatures, CRS, detection mode, audit log | ✓ | ✓ |
| Rate limits per client and per path | ✓ | ✓ |
| Geo filtering, bot protection with proof-of-work challenges | ✓ | ✓ |
| `X-Prismwaf-*` headers for the application | ✓ | ✓ |
| CAPTCHAs, alerts, reloading the GeoIP database while running | | ✓ |
| API schemas, business flow limits, bans, connection limits | | ✓ |
| Caching, load balancing, TLS and ACME | (your server) | ✓ |
| Extra process and network hop | none | one |
| Application language | Go | any |

Start with the library when a Go service should protect itself, e.g.
inside a platform you do not control. Move to the
[proxy or sidecar](deployment.md) when you need the other protections;
the options map to the same flags, so the rules and the audit events stay
the same.

## Reference

- API documentation: `go doc github.com/cmc-labo/prism-waf/prismwaf`, or
  the [package source](../prismwaf/prismwaf.go) and its
  [examples](../prismwaf/example_test.go).
- [Options and flags](deployment.md#options): each option and the
  command flag it matches.
- [Responses](../prismwaf/prismwaf.go): `403`, `413`, `429` with
  `Retry-After`; gRPC calls get a gRPC status.
- [Audit events](audit-log.md#audit-log) and their reasons.
- [Headers for the backend](internal-headers.md), which the library sets
  like the proxy.

Only the `prismwaf` package is a public API; the packages under
`internal/` may change at any time. The API may still change in minor
ways before a 1.0 release.
