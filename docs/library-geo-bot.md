# Geo filtering and bot protection in the Go library

This guide sets up geo filtering and bot protection in a Go program with
the [`prismwaf`](library.md) package, step by step: what to prepare, the
smallest working setup, how handlers use the results, how to roll it out
without locking users out, configurations for common cases, tests, and
what to do when something goes wrong.

The runnable program for this guide is
[`examples/library-protections`](../examples/library-protections/main.go).

- [What you get](#what-you-get)
- [1. Prepare](#1-prepare)
- [2. The smallest setup](#2-the-smallest-setup)
- [3. Use the results in handlers](#3-use-the-results-in-handlers)
- [4. Roll it out](#4-roll-it-out)
- [Configurations for common cases](#configurations-for-common-cases)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Option reference](#option-reference)

## What you get

| | Geo filtering (`Options.Geo`) | Bot protection (`Options.Bot`) |
|-|-------------------------------|--------------------------------|
| For each request | Looks up the client's country | Scores the client from 0 to 100 for signs of automation and sorts it into a category |
| Tells your handlers | `prismwaf.HeaderCountry`: `"JP"`, `"XX"` (unknown), `""` (private address) | `HeaderBotScore`, `HeaderBotCategory`, `HeaderBotVerified` |
| Can reject | Countries not in `Allow`, or in `Block`: `403` | Clients from `ChallengeScore` must solve a proof-of-work page, which a browser does in about a second; `BlockScore` and `BlockCategories`: `403` |
| Needs | A country database file | Nothing; a shared key with more than one instance |

Both are optional and independent. Geo filtering without `Allow` or
`Block` only informs your handlers. Bot protection always challenges
clients from the challenge score, unless they are exempt; `BlockScore`
and `BlockCategories` add outright rejections. In detection mode, neither
rejects or challenges anybody.

How the scores and categories are computed is described in
[Bot protection](bot-protection.md); the country lookup in
[Geo filtering](geo-filtering.md). The library uses the same code as the
`prismwaf` command.

## 1. Prepare

**A country database**, for geo filtering. Any MaxMind DB file with
countries works:

| Database | Licence | Get it |
|----------|---------|--------|
| MaxMind GeoLite2 Country | Free with an account | `geoipupdate`, see [Download and updates](geo-filtering.md#download-and-updates) |
| DB-IP IP to Country Lite | CC BY 4.0, no account | A new file each month from db-ip.com |
| City databases of either | | Work too; only the country is used |

`New` checks that the file has countries and fails otherwise, e.g. for an
ASN database. The file is read into memory once (about 8 MB); to use an
updated file, create a new WAF, e.g. by restarting the program.

**A key for bot protection**, of at least 32 bytes. It signs the
challenges and the clearance cookies:

```sh
openssl rand -base64 32 > bot.key && chmod 600 bot.key
```

Without a key, each process generates a random one. That works for a
single instance, but users solve the challenge again after every restart,
and with several instances, a cookie from one is rejected by the others.

```go
key, err := os.ReadFile("bot.key")
if err != nil {
	log.Fatal(err)
}
key = bytes.TrimSpace(key) // the newline of openssl
```

In Kubernetes, mount a Secret as a file, or pass it in an environment
variable and use `[]byte(os.Getenv("BOT_KEY"))`.

## 2. The smallest setup

```go
waf, err := prismwaf.New(prismwaf.Options{
	Mode: prismwaf.ModeDetect, // start here, see "Roll it out"
	Geo:  &prismwaf.GeoOptions{DB: "/var/lib/geoip/GeoLite2-Country.mmdb"},
	Bot:  &prismwaf.BotOptions{Secret: key},
	// The load balancer in front of the program, if any.
	TrustedProxies: []string{"10.0.0.0/8"},
})
if err != nil {
	log.Fatal(err)
}
srv := &http.Server{
	Addr:              ":8080",
	Handler:           waf.Middleware(mux), // the whole router
	ReadHeaderTimeout: 10 * time.Second,
	MaxHeaderBytes:    64 << 10,
}
log.Fatal(srv.ListenAndServe())
```

Three things matter here:

- **Wrap the whole router.** The challenge page posts its solution to
  `/.prismwaf/challenge`, which the middleware answers itself; your
  router has no such route. With router middleware (`r.Use`), make sure it
  runs for every path: chi and echo do, gorilla/mux does not.
- **`TrustedProxies`** behind a load balancer or CDN. Otherwise every
  client has the load balancer's address: a private address, so no
  country, and one bot clearance for everyone behind it.
- **Order with your other middleware.** Put the WAF outside of
  authentication and sessions, so that rejected requests cost nothing;
  put access logging outside of the WAF, so that it logs the `403`s too:

```go
handler := accessLog(waf.Middleware(sessions(auth(mux))))
```

## 3. Use the results in handlers

The middleware deletes every `X-Prismwaf-*` header that a client sends,
then sets its own, so handlers can trust them as long as every request
passes the middleware ([details](internal-headers.md)). Read them in one
place:

```go
type clientInfo struct {
	Country  string // "JP"; "XX" unknown; "" private address or no Geo
	Score    int    // 0 to 100; 0 without Bot
	Category string // "browser", "search_engine", "ai_crawler", ...
	Verified bool   // a search engine bot verified with DNS
}

func clientOf(r *http.Request) clientInfo {
	score, _ := strconv.Atoi(r.Header.Get(prismwaf.HeaderBotScore))
	return clientInfo{
		Country:  r.Header.Get(prismwaf.HeaderCountry),
		Score:    score,
		Category: r.Header.Get(prismwaf.HeaderBotCategory),
		Verified: r.Header.Get(prismwaf.HeaderBotVerified) == "true",
	}
}
```

Ways to use them:

| Goal | Code |
|------|------|
| Language or currency by country | `if c.Country == "JP" { ... }`, with `w.Header().Set("Vary", prismwaf.HeaderCountry)` |
| Ask more of slightly suspicious clients than of everyone | `if c.Score >= 30 { /* e-mail confirmation, CAPTCHA, manual review */ }` |
| Skip expensive work for bots | `if c.Category != "browser" { /* no recommendations */ }` |
| Treat real search engines well | `if c.Verified { /* full page, no interstitials */ }` |
| Record it with orders or sign-ups, for fraud review | Store `c.Country` and `c.Score` with the record |

The values are hints, not proof: a VPN changes the country, and a score
is an estimate. Do not use them to grant access. If a response depends
on them and can be cached by a CDN or browser, name the header in `Vary`,
or one client's version is served to others.

The score is set for every request that reaches your handlers: also for
exempt paths and clients, for clients with a clearance cookie, and in
detection mode. A client that solved the challenge keeps its score; the
cookie only lets it through. A verified search engine bot is let through
whatever its score, unless its category is in `BlockCategories`.

## 4. Roll it out

Blocking the wrong countries or challenging real users costs more than
the attacks you stop in the first week. Go step by step:

1. **Detect.** `Mode: prismwaf.ModeDetect` as above. Nobody is rejected
   or challenged; handlers get the headers; would-be rejections are
   written to the audit log with `"action": "detect"`.
2. **Review** the audit log after a few days of normal traffic:
   ```sh
   # Countries that would be blocked, by number of clients
   jq -r 'select(.reason == "geo") | .country' audit.log | sort | uniq -c | sort -rn
   # Clients that would be challenged, by category and signal
   jq -r 'select(.reason == "bot") | [.bot.category, (.bot.signals // [] | join(","))] | @tsv' audit.log | sort | uniq -c | sort -rn
   # Paths they asked for: are API clients, webhooks or apps among them?
   jq -r 'select(.reason == "bot") | .request.uri' audit.log | sort | uniq -c | sort -rn | head -20
   ```
   Add `ExemptPaths` for APIs, webhooks and feeds, `Exempt` for your
   monitoring and partners, and `AllowCategories` for previews you want,
   until what remains is traffic you want to stop.
3. **Enforce.** Remove `Mode`. Watch the audit log for `"action":
   "challenge"` and `"action": "block"` and for user reports with an event
   ID.
4. **Tighten** one setting at a time: a country list, `BlockCategories`,
   then perhaps a `BlockScore`.

Make the mode a setting (`prismwaf.Mode(os.Getenv("WAF_MODE"))`), so that
you can go back to detection without a new build. The
[bot protection guide](bot-protection-guide.md) has more on reviewing and
tuning.

## Configurations for common cases

**Only pass on the country**, e.g. for languages, and block nothing:

```go
Geo: &prismwaf.GeoOptions{DB: db},
```

**A service for one country**, with an office abroad:

```go
Geo: &prismwaf.GeoOptions{
	DB:     db,
	Allow:  []string{"JP"},
	Exempt: []string{"198.51.100.0/24"}, // the office in Singapore
},
```

`"XX"` stands for addresses the database does not know; add it to
`Allow` if users get blocked with `XX` in the audit log. Private and
loopback addresses are never looked up or blocked.

**Block countries that only send attacks:**

```go
Geo: &prismwaf.GeoOptions{DB: db, Block: []string{"KP"}},
```

**Content site: keep AI crawlers and scrapers out, search engines in:**

```go
Bot: &prismwaf.BotOptions{
	Secret:          key,
	BlockCategories: []string{"ai_crawler"},
	ExemptPaths:     []string{"/feed.xml", "/sitemap.xml"},
},
```

Googlebot, Bingbot and the other verifiable search engines are checked
with DNS and let through; impersonators get a higher score. This needs
outgoing DNS from the program.

**Web pages and an API on one server:**

```go
Bot: &prismwaf.BotOptions{
	Secret:      key,
	ExemptPaths: []string{"/api/*", "/webhooks/*"},
},
```

API clients and webhooks are programs and cannot solve a challenge.
Exempt paths are not challenged and not blocked by category either; rate
limits, geo filtering and inspection still apply to them.

**Protect only the pages that bots abuse**, such as search or sign-up,
and leave the rest of the site alone:

```go
Bot: &prismwaf.BotOptions{
	Secret: key,
	Paths:  []string{"/search", "/signup", "/products/*"},
},
```

Only `GET` and `HEAD` requests get the challenge page. Other methods from
clients over the challenge score get a plain `403`, since a form
submission cannot be repeated after a challenge. Protect the page with the
form too (`/signup` above covers its `GET`), so that users solve the
challenge before they submit.

**Several instances behind a load balancer:**

```go
Bot:            &prismwaf.BotOptions{Secret: key}, // the same key everywhere
TrustedProxies: []string{"10.0.0.0/8"},
```

Clearance cookies are bound to the client's address (its `/64` for IPv6)
and `User-Agent`, so every instance must see the real client address.

## Testing

**Handlers.** Test your handlers without the middleware, and set the
headers yourself, as the middleware would:

```go
func TestSignupAsksSuspiciousClients(t *testing.T) {
	r := httptest.NewRequest("POST", "/signup", nil)
	r.Header.Set(prismwaf.HeaderBotScore, "40")
	rec := httptest.NewRecorder()
	signup(rec, r)
	if rec.Code != http.StatusAccepted {
		t.Errorf("got %d", rec.Code)
	}
}
```

**The setup.** Through the middleware, use detection mode to see what
it would do, and `DisableVerify` to avoid DNS lookups:

```go
waf, _ := prismwaf.New(prismwaf.Options{
	Mode:     prismwaf.ModeDetect,
	Bot:      &prismwaf.BotOptions{DisableVerify: true},
	AuditLog: io.Discard,
})
r := httptest.NewRequest("GET", "/", nil)
r.Header.Set("User-Agent", "curl/8.5.0")
rec := httptest.NewRecorder()
waf.Middleware(app).ServeHTTP(rec, r) // app sees HeaderBotCategory "automation"
```

For geo filtering, a test needs a database file. Use a real one in an
integration test, e.g. downloaded in CI, and pick addresses whose country
is stable, such as those of large providers. The tests of the example
program build a small database with PrismWAF's internal test helper, which
only works inside this module.

**By hand.** `curl` is challenged, since it does not send the headers of a
browser. Open the page in a browser instead: it shows "Checking your
browser" for a moment, then the page, and the cookie `prismwaf_clearance`
appears in the developer tools. To see what curl would get without a
challenge, run in detection mode.

```sh
openssl rand -base64 32 > bot.key
BOT_SECRET_FILE=bot.key go run ./examples/library-protections
curl -i http://localhost:8080/            # 403 text/html: the challenge
curl http://localhost:8080/api/status     # {"bot_category":"automation",...}
WAF_MODE=detect BOT_SECRET_FILE=bot.key go run ./examples/library-protections
curl http://localhost:8080/               # Hello! ... score=60 category=automation
```

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `HeaderCountry` is always empty | Every client has a private address: the program is behind a proxy that is not in `TrustedProxies`, or you test from localhost | Set `TrustedProxies`; test from a public address or through the proxy |
| All clients behind the load balancer are challenged or cleared together | As above: the proxy's address is used | Set `TrustedProxies` |
| Users get `403` with `XX` | Their address is not in the database | Add `"XX"` to `Allow`, or update the database |
| After "Checking your browser", the browser shows your router's `404` or `405` | The solution, `POST /.prismwaf/challenge`, did not reach the middleware: router middleware that skips unknown paths | Wrap the whole router |
| "The browser check failed" | The solution reached another instance with another key, or the address or `User-Agent` changed during the check | Set the same `Secret` on every instance; set `TrustedProxies` |
| The challenge comes back after every page | The browser does not keep the cookie (cookies blocked), or the clearance is rejected as above | Ask the user to allow cookies for the site; see the row above |
| Users are challenged again and again | The key changes at each restart, or their address changes (mobile networks, some VPNs) | Set `Secret`; a longer `ClearanceTTL` does not help with changing addresses |
| An app, webhook or partner gets `403` with HTML | It is a program and cannot solve the challenge | `ExemptPaths` for its paths, or `Exempt` for its addresses |
| Googlebot is challenged | No outgoing DNS, or a search engine that cannot be verified | Allow DNS from the program; for others, `Exempt` their published ranges ([details](bot-protection-guide.md#search-engines-and-seo)) |
| `New` fails with "has no country" | Not a country or city database | Use a country database |
| `New` fails with "the secret must be at least 32 bytes" | The key is short, or the file is empty | `openssl rand -base64 32` |

Every rejection has an event ID in the response and the audit log; look
it up with `jq 'select(.id == "...")' audit.log` to see the reason, the
score and its signals.

## Option reference

`GeoOptions` (flag of the command in brackets):

| Field | Default | Meaning |
|-------|---------|---------|
| `DB` | required | Path of the country database (`-geo-db`) |
| `Allow` | none | Only these countries, ISO codes; `"XX"` for unknown (`-geo-allow`) |
| `Block` | none | Not these countries; not with `Allow` (`-geo-block`) |
| `Exempt` | none | IPs or CIDRs never blocked by country (`-geo-exempt`) |

`BotOptions`:

| Field | Default | Meaning |
|-------|---------|---------|
| `ChallengeScore` | 50 | Score from which clients get the challenge (`-bot-challenge-score`) |
| `BlockScore` | off | Score from which requests get `403` (`-bot-block-score`) |
| `Difficulty` | 18 | Proof-of-work bits, 1 to 30; each doubles the browser's work (`-bot-difficulty`) |
| `ClearanceTTL` | 24h | How long a solved challenge is valid, at least 1m (`-bot-clearance-ttl`) |
| `Secret` | random per process | Key of 32+ bytes; the bytes, not a file name (`-bot-secret-file`) |
| `Paths` | all | Protect only these paths, e.g. `"/search"`, `"/articles/*"` (`-bot-path`) |
| `ExemptPaths` | none | Never protect these paths, in addition to `/robots.txt`, `/favicon.ico`, `/.well-known/*` (`-bot-exempt-path`) |
| `Exempt` | none | IPs or CIDRs never challenged or blocked (`-bot-exempt`) |
| `DisableVerify` | `false` | Do not check search engine bots with DNS (`-bot-verify=false`) |
| `AllowCategories` | none | Categories let through, e.g. `"social"` (`-bot-allow-category`) |
| `BlockCategories` | none | Categories rejected, e.g. `"ai_crawler"` (`-bot-block-category`) |

Not in the library yet: CAPTCHAs, alerts, and reloading the database
while running. They are available in the [proxy](deployment.md).
