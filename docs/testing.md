# Testing

PrismWAF has two kinds of tests:

- **Unit tests** next to the code (`go test ./...`). They test each package
  with fakes: a fake DNS resolver, a fake `siteverify` API, a fixed clock.
- **End-to-end (E2E) tests** in [`e2e/`](../e2e). They build the
  `prismwaf` binary, start it with command-line flags in front of a test
  backend, and send it real HTTP requests. Some also drive headless
  Chromium.

Detection and false positive rates on attack and legitimate test sets
(`evaluation/`) and fuzzing are described in
[Security testing](security-testing.md).

| Feature | E2E tests | Results |
|---------|-----------|---------|
| [Bot protection](bot-protection.md) | [`bot_test.go`, `captcha_test.go`, `browser_test.go`, `live_test.go`](#bot-protection) | [2026-11-13](#results) |
| [OWASP Core Rule Set](crs.md) | [`crs_test.go`](#owasp-core-rule-set) | [2026-11-14](#results-1) |
| [ACME expiry notifications](acme.md#expiry-notifications) | [`acme_test.go`, `acmeca_test.go`](#acme-expiry-notifications) | [2026-11-15](#results-2) |
| [Geo filtering](geo-filtering.md) | [`geo_test.go`](#geo-filtering) | [2026-11-17](#results-3) |
| [API protection](api-protection.md) | [`api_test.go`, `grpc_test.go`](#api-protection) | [2026-11-18](#results-4) |
| [Business flow protection](business-logic.md) | [`abuse_test.go`](#business-flow-protection) | [2026-11-19](#results-5) |
| [Denial of service protection](ddos.md) | [`ddos_test.go`](#denial-of-service-protection) | [2026-11-20](#results-6) |
| [Deployment options](deployment.md) | [`deploy_test.go`](#deployment-options) | [2026-11-22](#results-7) |
| [Rate limit alerts](rate-limiting.md#alerts) | [`alert_test.go`](#rate-limit-alerts) | [2026-11-25](#results-8) |
| [Event details](audit-log.md#details-for-clients-and-in-the-log) | [`details_test.go`](#event-details) | [2026-11-30](#results-9) |
| [Caching](caching.md) | [`cache_test.go`](#caching) | [2026-12-04](#results-10) |

```sh
go test ./...                                      # unit tests
go test -tags e2e ./e2e/                           # E2E tests, ~5 minutes
go test -tags e2e -short ./e2e/                    # without the tests that wait for timers, ~35s
go test -tags e2e -run 'TestCRS' ./e2e/            # E2E tests of one feature
PRISMWAF_E2E_LIVE=1 go test -tags e2e -v ./e2e/   # also with real DNS and CAPTCHA providers
```

The E2E tests have the `e2e` build tag, so `go test ./...` skips them.

- [Requirements](#requirements)
- [How the E2E tests work](#how-the-e2e-tests-work)
- [Bot protection](#bot-protection)
- [OWASP Core Rule Set](#owasp-core-rule-set)
- [ACME expiry notifications](#acme-expiry-notifications)
- [Geo filtering](#geo-filtering)
- [API protection](#api-protection)
- [Business flow protection](#business-flow-protection)
- [Denial of service protection](#denial-of-service-protection)
- [Deployment options](#deployment-options)
- [Rate limit alerts](#rate-limit-alerts)
- [Event details](#event-details)
- [Caching](#caching)

## Requirements

| Tests | Needs | Without it |
|-------|-------|------------|
| HTTP tests (`TestBot*`, `TestCaptcha*`, `TestCRS*`, `TestACME*`, `TestNotify*`, `TestGeo*`, `TestGraphQL*`, `TestOpenAPI*`, `TestGRPC*`) | Go, `sh` | — |
| Browser tests (`TestBrowser*`) | Chromium or Chrome, Node.js 22 or later | Skipped |
| Live tests (`TestLive*`) | `PRISMWAF_E2E_LIVE=1`, Internet access, a browser for `TestLiveCaptcha` | Skipped |
| `TestLiveWebhook` | `PRISMWAF_E2E_WEBHOOK` (a webhook URL) and `PRISMWAF_E2E_WEBHOOK_FORMAT` | Skipped |
| `TestGeoLiveDatabase` | `PRISMWAF_E2E_GEO_DB` (a real country database) | Skipped |

The browser is found as `chromium`, `chromium-browser`, `google-chrome` or
`google-chrome-stable` in `PATH`, or set with `PRISMWAF_E2E_CHROME`. The
tests start it headless with `--no-sandbox` and drive it through the
DevTools protocol with [`e2e/browser/cdp.mjs`](../e2e/browser/cdp.mjs).

## How the E2E tests work

```
 test client ──► prismwaf (the built binary, with flags) ──► test backend
 (HTTP, cookie jar,   │                                      (answers with what
  X-Forwarded-For)    │ HTTPS_PROXY + SSL_CERT_FILE           it received)
                      ▼
               fake siteverify API
               (Turnstile, hCaptcha, reCAPTCHA URLs)
```

- **One binary, many processes.** `TestMain` builds `prismwaf` once; each
  test starts its own process with its own flags, audit log file and
  backend, and stops it at the end. On failure, the test prints the
  process's log.
- **The test backend** answers with the method, URI and body it received
  and the `X-PrismWAF-Bot-*` headers, so the tests see what an application
  behind PrismWAF sees, and that allowed requests arrive unchanged.
- **The audit log** is read back after each blocked request: the event ID
  in the response must lead to an event with the expected reason, rule and
  details.
- **Many clients.** Where the client address matters, prismwaf runs with
  `-trusted-proxies 127.0.0.1`, so that each simulated client sets its own
  address in `X-Forwarded-For`.
- **Clients** have a cookie jar, do not follow redirects, and send only the
  headers of the test (no automatic `Accept-Encoding`), so that every
  request is seen as sent.

## Bot protection

```sh
go test -tags e2e -run 'TestBot|TestCaptcha|TestBrowser|TestLive' ./e2e/
```

How the bot protection tests reach their dependencies:

- **Proof of work** is solved in Go, with the same SHA-256 search as the
  page's JavaScript; the browser tests run the JavaScript itself.
- **CAPTCHAs without the providers.** The binary calls the real
  `siteverify` URLs. The test sets `HTTPS_PROXY` to a proxy that connects
  every host to a fake API, and `SSL_CERT_FILE` to a test CA that signed the
  fake API's certificate for `challenges.cloudflare.com`,
  `api.hcaptcha.com` and `www.google.com`. The fake answers depending on
  the solution token (`pass`, `fail`, `other-site`, `bad-secret`, `down`,
  `low-score`, `wrong-action`) and records what PrismWAF sent.
- **CAPTCHAs with the providers** (live). Chromium maps the host names that
  the providers' test keys are for (`example.com`, `dummy-key-pass`,
  `testkey.google.com`) to 127.0.0.1 with `--host-resolver-rules`, loads
  the real widget, and clicks its checkbox.

### Bot score, categories and challenges (`e2e/bot_test.go`)

| Test | Checks |
|------|--------|
| `TestBotProtection/browsers_pass` | A request with browser headers reaches the backend with score 0, category `browser`, verified `false` |
| `…/bot_headers_from_clients_are_replaced` | `X-PrismWAF-Bot-*` headers sent by clients are overwritten |
| `…/proof_of_work` | Challenge page: status 403, form with token and the original URL with its query, CSP with a nonce that matches the script, `worker-src blob:`, `frame-ancestors 'none'`, `Cache-Control: no-store`, `X-Robots-Tag: noindex`. A wrong nonce gets the failure page and no cookie. The right one gets `303` to the original URL and a cookie that is `HttpOnly`, not `Secure` over HTTP, `SameSite=Lax`, `Path=/`, 24 hours; the cookie then works on the whole site |
| `…/clearance_is_bound_to_the_client_and_User-Agent` | The cookie is rejected from another address or `User-Agent`; IPv6 clients share it within a /64 and not across /64s |
| `…/challenges_are_bound_to_the_client` | A solved token is rejected from another address or `User-Agent`; a token whose difficulty was edited is rejected |
| `…/forged_cookies_are_rejected` | Cookies with an edited level (proof of work → CAPTCHA), edited expiry or MAC, or an empty value are rejected |
| `…/redirects_stay_on_the_site` | `//evil.example/x`, `https://evil.example/`, `/\evil.example`, `javascript:` redirect to `/` |
| `…/other_methods_and_HEAD` | `POST` without a cookie gets a plain 403 (no page), `HEAD` gets 403 without a body, `GET` of the verify path gets 405; `POST` works with a cookie |
| `…/exemptions` | `/robots.txt`, `/favicon.ico`, `/.well-known/*`, `-bot-exempt-path /api/*` and `-bot-exempt` addresses are not challenged; `/apix` and `/api/../admin` are |
| `…/categories` | `-bot-block-category scanner,ai_crawler` blocks sqlmap and GPTBot with a plain 403 and a `block` audit event with the category, but not on exempt paths; `-bot-allow-category monitoring` lets UptimeRobot through |
| `…/clearance_does_not_bypass_inspection` | A client with a clearance cookie is still blocked by the signatures (SQL injection) |
| `…/audit_events` | The challenge event has reason `bot`, action `challenge`, score, signals, category, `challenge: pow` and the client network; five challenges in a minute give one event and one event ID |
| `…/concurrent_clients` | 20 clients solving challenges at the same time |
| `TestBotBlockScore` | `-bot-block-score 80` blocks a score of 80 with a plain 403 and challenges 60 |
| `TestBotPaths` | `-bot-path /search -bot-path /articles/*` protects `/search`, `/articles`, `/articles/…` and nothing else |
| `TestBotHTTPS` | Over HTTPS, missing fetch metadata and client hints add 40 points, and the cookie is `Secure` |
| `TestBotSharedSecret` | Instances with the same `-bot-secret-file` accept each other's cookies; an instance with a random key does not |
| `TestBotFakeGooglebot` | Googlebot's `User-Agent` from a non-Google address scores 90 with `fake_bot` and is challenged; with `-bot-verify=false` it scores 50 |
| `TestBotInvalidFlags` | prismwaf refuses to start with invalid or inconsistent `-bot-*` flags, with an error that names the problem |

### CAPTCHA (`e2e/captcha_test.go`)

`TestCaptcha` runs for each provider (`turnstile`, `hcaptcha`, `recaptcha`,
`recaptcha-v3`) with `-bot-captcha-score 70`:

- The same `User-Agent` scoring 60 gets the proof of work and, scoring 80,
  the CAPTCHA, even with a proof-of-work cookie.
- The CAPTCHA page has the provider's widget and site key (or, for v3, the
  `grecaptcha.execute` call), loads the provider's script, and its CSP
  allows the provider's domains with a nonce that matches the script.
- The audit event has `challenge: captcha`.
- Rejected solutions: not solved; for another host name; wrong secret;
  provider returns 503; for v3, score below `-bot-captcha-min-score` and
  wrong action. Each gets "The CAPTCHA could not be verified" without a
  cookie. Only the problems that affect every user (host name, secret,
  provider) are logged as `WARN`.
- An empty solution is rejected without calling the provider.
- A solution is sent to the provider's URL (checked through the proxy's
  `CONNECT` target) with the secret from `-bot-captcha-secret-file`
  (without the newline), the token and the client address, plus the site
  key for hCaptcha only.
- The CAPTCHA cookie lets the client through at both scores, and is bound
  to the client address.

`TestCaptchaProviderUnreachable` checks that nobody passes while the
provider cannot be reached, and that a `WARN` names the cause.

### Browser (`e2e/browser_test.go`)

| Test | Checks |
|------|--------|
| `TestBrowserProofOfWork` | Headless Chromium (`HeadlessChrome`, score 60) solves the proof of work at the default difficulty 18 in its Web Workers, over HTTP and HTTPS: challenge (403), solution (303), page (200) with the original URL; the next page loads directly (200). No JavaScript errors or CSP violations |
| `TestLiveCaptcha` (live) | Turnstile, hCaptcha and reCAPTCHA v2 with the providers' test keys: the real widget loads, is solved (with a click on the checkbox for hCaptcha and reCAPTCHA), and the client reaches the original URL with no JavaScript errors or CSP violations. The same keys on `127.0.0.1` are rejected as made for another host name, with a `WARN` |

### Live DNS (`e2e/live_test.go`)

`TestLiveVerifiedBots` verifies Googlebot (66.249.66.1) and Bingbot
(157.55.39.1) with real reverse and forward DNS lookups: they reach the
backend with verified `true` and category `search_engine`. The same
`User-Agent`s from 203.0.113.9 are challenged. The addresses come from
the operators' published ranges; if the test fails, check that they still
resolve, e.g. `host 66.249.66.1`.

### Results

Run on 2026-11-13 on Linux (aarch64, 2 vCPUs) with Go 1.25.0, Chromium
156 (headless) and Node.js 22.13.1, with `PRISMWAF_E2E_LIVE=1`:

| Test | Subtests | Result | Time |
|------|---------:|--------|-----:|
| `TestBotProtection` | 13 | Pass | 0.05s |
| `TestBotBlockScore`, `TestBotPaths`, `TestBotHTTPS`, `TestBotSharedSecret`, `TestBotFakeGooglebot`, `TestBotInvalidFlags` | — | Pass | 0.4s |
| `TestCaptcha` | 4 | Pass | 0.3s |
| `TestCaptchaProviderUnreachable` | — | Pass | 0.02s |
| `TestBrowserProofOfWork` | 2 | Pass | 8.5s |
| `TestLiveCaptcha` | 3 | Pass | 48s |
| `TestLiveVerifiedBots` | — | Pass | 0.5s |

The whole run took 59 seconds; without the live tests, it takes about 12
seconds, most of it starting Chromium. `go test -race -count=3` of the E2E
tests passed as well.

Measured in the browser tests:

| Page | Documents | Time |
|------|-----------|-----:|
| Proof of work, difficulty 18, HTTP | 403 → 303 → 200 | 230ms |
| Proof of work, difficulty 18, HTTPS | 403 → 303 → 200 | 455ms |
| Next page with the clearance cookie | 200 | 110-130ms |
| Turnstile (test keys) | 403 → 303 → 200 | 2.7s |
| hCaptcha (test keys, click) | 403 → 303 → 200 | 2.9s |
| reCAPTCHA v2 (test keys, click) | 403 → 303 → 200 | 10.2s |

The proof-of-work time depends on the machine and the browser's number of
cores; the times of the CAPTCHAs are mostly the providers' scripts loading
over the network.

**Mutation check.** To check that the tests catch regressions, these
changes were made to the code one at a time; each was caught by the HTTP
tests, and the code was restored:

| Change | Failing tests |
|--------|--------------:|
| CAPTCHA host name not checked | 5 |
| Clearance cookie not bound to the `User-Agent` | 13 |
| `-bot-allow-category` ignored | 3 |
| No CAPTCHA tier (`-bot-captcha-score` ignored) | 6 |
| `X-PrismWAF-Bot-Verified` from the client passed to the backend | 3 |
| No `Content-Security-Policy` on the challenge page | 4 |

**Problems found and fixed:**

| Problem | Found by | Fix |
|---------|----------|-----|
| `-bot-*` flags without `-bot-protection` were rejected only if their value differed from the zero value, so `-bot-difficulty`, `-bot-challenge-score`, `-bot-block-score`, `-bot-clearance-ttl` and `-bot-verify` were silently ignored; likewise `-bot-captcha-min-score` without `-bot-captcha` | `TestBotInvalidFlags` | Every `-bot-*` flag given on the command line now requires `-bot-protection`, and every `-bot-captcha-*` flag requires `-bot-captcha` |
| The reCAPTCHA v2 widget was blocked by the challenge page's CSP when it connected to `https://www.google.com/recaptcha/api2/clr`; solving still worked, but the browser reported CSP violations | `TestLiveCaptcha/recaptcha` | `connect-src https://www.google.com/recaptcha/` added for reCAPTCHA v2 |

**Not covered:**

- reCAPTCHA v3 with the real provider: Google offers no test keys for it.
  It is covered with the fake `siteverify` API.
- Image challenges of hCaptcha and reCAPTCHA, which the test keys never
  show.
- Clearance cookie expiry, as `-bot-clearance-ttl` is at least a minute;
  the unit tests cover it with a fixed clock.
- Behavior behind a real CDN or load balancer; the tests use
  `X-Forwarded-For` from 127.0.0.1.

## OWASP Core Rule Set

```sh
go test -tags e2e -run 'TestCRS' -v ./e2e/
```

The tests send requests with the headers of a browser and the host name
`app.example`: a numeric `Host` such as `127.0.0.1` matches rule 920350
(3 points), which the tests use on purpose only where they test it.

### What is tested (`e2e/crs_test.go`)

| Test | Checks |
|------|--------|
| `TestCRSDefaults` | At the defaults (`-engine crs`), 15 attacks are blocked with `403`, a `crs` audit event with the expected category, rule and field, deciding rule 949110, an anomaly score of at least 5 and the matched rules: SQL injection in the query, a form, nested JSON (`json.user.name`), multipart and a cookie; `UNION SELECT`; XSS in the query and JSON (`json.comment`); path traversal (`lfi`); command injection and Log4Shell (`rce`); PHP injection in XML; SQL injection and XSS in XML that is not well-formed; sqlmap's `User-Agent` (rule 913100). 9 normal requests reach the backend with their body unchanged and are not logged: a page with a query, a search with apostrophes, Japanese text, a form, JSON (small and 19 KiB), XML, multipart, `OPTIONS`. The response contains only the event ID. The startup log names CRS 4.25.0 and the settings |
| `TestCRSRejections` | With `-crs-max-args 20 -max-body 4096`: invalid JSON, XML and multipart get `400` with rule 200002, an unterminated multipart body rule 200003; 20 arguments pass, 21 (in a form, in the query and body together, or as a JSON array) get `400` with rule 9500001; a body of exactly 4096 bytes passes, a larger one gets `413` (`body_too_large`); `DELETE` gets `403` (rule 911100), a `text/plain` body `403` (rule 920420); a 60 KiB header passes, 100 KiB gets `431` and is not logged, on a new and on a reused connection |
| `TestCRSDetectMode` | With `-mode detect`, attacks reach the backend with their body, and each is logged with `"action": "detect"` |
| `TestCRSAnomalyThreshold` | Threshold 3: a numeric `Host` (one warning, score 3, rule 920350) is blocked, a host name is not. Threshold 5: the numeric `Host` passes, `DELETE` (one critical rule) is blocked. Threshold 10: `DELETE` passes, `UNION SELECT` (several rules) is blocked |
| `TestCRSParanoiaLevel` | 12 times `'(` in a parameter passes at level 1 and is blocked at level 2 by rule 942430. At level 2, the clean requests pass except the known false positives below |
| `TestCRSExclusions` | Every use case of [OWASP Core Rule Set](crs.md#use-cases), with the rule files from the documentation (`-crs-rules-before` file, `-crs-rules-after` glob of two files) and threshold 3: `PUT`, `PATCH`, `DELETE` and `text/plain` allowed; HTML allowed in `json.content` on `/cms/` only, while `json.title`, `/api/` and SQL injection in the same field are still blocked; `password` excluded from the SQL injection rules but `user` not; rule 920350 removed (a numeric `Host` passes at threshold 3); rule 942100 removed on `/search` only; sqlmap allowed from 10.0.0.50 (`X-Forwarded-For`), but not from 10.0.0.51, and its payloads still blocked; threshold 10 on `/legacy/` only |
| `TestCRSEngineBoth` | With `-engine both`, SQL injection is blocked by the built-in signatures and logged once with `"reason": "signature"`; `DELETE` and `text/plain`, which only the CRS checks, are blocked with `"reason": "crs"`; the clean requests pass; three requests, three events |
| `TestCRSConcurrent` | 32 clients sending 320 requests at once, half attacks and half clean; each gets the right status and audit event |
| `TestCRSInvalidFlags` | prismwaf refuses to start with an unknown `-engine`, paranoia level 5, a negative threshold or argument limit, `-crs-rules-*` without the CRS, a glob that matches no file, `Include` in a rule file, or an unknown directive, with an error that names the problem and, for rule files, the file |
| `TestCRSLatency` | Measures the latency through the binary with each engine; see below |

### Results

Run on 2026-11-14 on Linux (aarch64, 2 vCPUs) with Go 1.25.0:

| Test | Result | Time |
|------|--------|-----:|
| `TestCRSDefaults` | Pass | 0.2s |
| `TestCRSRejections` | Pass | 0.9s |
| `TestCRSDetectMode` | Pass | 0.1s |
| `TestCRSAnomalyThreshold` | Pass | 0.2s |
| `TestCRSParanoiaLevel` | Pass | 0.3s |
| `TestCRSExclusions` | Pass | 0.1s |
| `TestCRSEngineBoth` | Pass | 0.2s |
| `TestCRSConcurrent` | Pass | 1.3s |
| `TestCRSInvalidFlags` | Pass | 0.1s |
| `TestCRSLatency` | Pass | 11s |

`go test -race` and 10 repeated runs of `TestCRSConcurrent` passed as well.

**Latency.** Time from sending a request to receiving the backend's
response through prismwaf, over 21 requests on a reused connection, at
paranoia level 1:

| Request | `builtin` | `crs` | `both` |
|---------|----------:|------:|-------:|
| Typical `GET` (`/products?category=books&sort=price&page=2`) | 0.24 ms | 0.97 ms | 0.87 ms |
| 19 KiB JSON body with 900 values | 3.3 ms | 253 ms | 252 ms |

(Medians; the 90th percentiles were up to twice as high for the `GET` and
about 10% higher for the JSON body.) The CRS's cost grows with the number
of values in the body, about 0.25 ms per value on this machine; see
[Performance](crs.md#performance).

**False positives at paranoia level 2** among the normal requests of the
tests, which are worth an exclusion before blocking at level 2:

| Request | Rule |
|---------|------|
| `?q=O'Brien's pub` | 932240 (command injection evasion) |
| JSON with `"O'Brien's item"` | 932240 |
| JSON with `"note":"gift wrap, please"` | 942200 (SQL comment or space obfuscation) |

**Mutation check.** These changes to the code were each caught by the
tests, and the code was restored:

| Change | Failing tests |
|--------|--------------:|
| Coraza's body limit at `-max-body` again (the bug below) | 2 |
| `-crs-rules-before` files not loaded | 12 |
| Argument limit not enforced | 4 |
| `-crs-anomaly-threshold` ignored | 2 |
| `-crs-paranoia-level` ignored | 2 |
| Request body not passed to the CRS | 99 |

**Problems found and fixed:**

| Problem | Found by | Fix |
|---------|----------|-----|
| With `-engine crs` or `both`, a body of exactly `-max-body` bytes was rejected with `413`, while `-max-body` allows it (and `-engine builtin` did). Coraza rejects a body that *reaches* its limit | `TestCRSRejections` | Coraza's limit is now one byte above `-max-body`, which PrismWAF enforces itself |
| An error in a `-crs-rules-*` file did not say which file it was in, e.g. `unknown directive "secnosuchdirective"` | `TestCRSInvalidFlags` | The error now starts with the file name |

**Findings that need no change**, now documented in
[OWASP Core Rule Set](crs.md):

- Coraza's XML parser accepts XML that is not well-formed, such as
  unclosed elements or plain text, without rule 200002; only mismatched
  tags are rejected. The body is still inspected as a whole: SQL injection
  and XSS in such bodies are blocked.
- An unterminated multipart body is rejected by rule 200003 (strict
  multipart validation), not 200002.
- Go's limit on the request line and headers is 64 KiB plus a margin of
  4 KiB, and a little more on a reused connection: a 70 KiB header passed
  on a reused connection, 100 KiB did not.

**Not covered:**

- Paranoia levels 3 and 4 and the false positives they bring.
- The `500` response when the CRS engine fails, which cannot be caused from
  outside.
- Large bodies near the default `-max-body` of 128 KiB; the latency of
  bodies of this size is in [Performance](crs.md#performance).

## ACME expiry notifications

```sh
go test -tags e2e -run 'TestACME|TestNotify' -v ./e2e/
```

The tests run prismwaf with `-acme-domains` against a fake ACME CA, and
check the [expiry notifications](acme.md#expiry-notifications) that arrive
at a real webhook endpoint (an HTTP server in the test) and from a real
command (a shell script):

```
 fake ACME CA ◄─── ACME (RFC 8555) ───── prismwaf ── POST ──► webhook endpoint
 (acmeca_test.go)                         │    ▲               (records the body
      │                                   │    │                and headers)
      └── validates TLS-ALPN-01 / HTTP-01 ─────┘
                                          └── sh -c ──► command (records stdin
                                                        and PRISMWAF_* variables)
```

- **The fake CA** implements the ACME protocol as prismwaf's ACME library
  uses it: directory, nonces, account, orders, authorizations,
  challenges, finalization and certificate download. It validates the
  challenges for real, TLS-ALPN-01 with a handshake on `-listen` and
  HTTP-01 with a request to `-http-redirect`, and issues certificates
  from its own root. JWS signatures are not checked. A mode makes it fail:
  validation fails as if it could not connect (`connection` problem), new
  orders are rejected (`rejectedIdentifier`), or every request gets `503`.
- **Certificates in the cache** are written by the test in the format of
  the ACME library, with any validity period, as if prismwaf had obtained
  them before. This is how a certificate close to expiry is set up without
  waiting weeks.
- **Timers are not shortened.** prismwaf checks certificates at startup
  and then every minute, and retries notifications after 10 seconds and a
  minute; the tests wait for them. These tests are skipped with `-short`
  and run in parallel with each other, which adds about two minutes.

### What is tested (`e2e/acme_test.go`)

| Test | Checks |
|------|--------|
| `TestACMECertificate` | A certificate is obtained with TLS-ALPN-01, and with HTTP-01 when the CA offers only that; it is served with its chain and verifies against the CA, HTTPS requests reach the backend, other requests to `-http-redirect` get `308` to HTTPS. No notification and no warning is logged for a valid certificate. After a restart, the cached certificate is served without a new order |
| `TestACMENotifyUnavailable` | The CA cannot validate two domains: each gets `certificate_unavailable` (`critical`) at the webhook (`json`) and from the command, with `failures` 1, `retry_at` 10 minutes later, the error with the CA's reason (`Timeout during connect`), the message and `text`; the command gets the event on standard input (without `text`) and in `PRISMWAF_*` variables. The CA's reason is logged as `ACME validation failed` with a hint. Client handshakes fail and do not make prismwaf contact the CA again during the backoff; nothing is notified twice |
| `TestACMENotifyRateLimit` | Three domains fail at once with `-acme-notify-rate-limit 1/3s`: the first `certificate_unavailable` is sent at once, the other two are logged as `notification held back: rate limit reached` and arrive 3 seconds later as one `notification_digest` (`critical`) with both events in `held`, a message that lists them one per line, `PRISMWAF_HELD=2` for the command and the same text for the `slack` webhook. Nothing more is sent in the next window |
| `TestACMENotifyCommandIsNotInjected` | The CA rejects the order with a detail containing `$(touch …)`, backticks and `;`. A command that uses `$PRISMWAF_ERROR` and `$PRISMWAF_MESSAGE` (also unquoted) gets the detail as text, and nothing in it is run. The `slack` webhook gets only `{"text": …}` |
| `TestACMENotifyExpiring` | A cached certificate with 10 days left of 90 and a CA that cannot validate: renewal is attempted at once and fails, without a notification; at the next check, a minute later, `certificate_expiring` (`warning`) with the issuer, serial and `not_after` of the certificate, as `{"content": …}` to the `discord` webhook and to the command (`PRISMWAF_NOT_AFTER`). The old certificate keeps being served |
| `TestACMERenewalAtStartup` | The same certificate and a CA that works: it is renewed at once, and nothing is notified or warned, also at the next check |
| `TestACMENotifyExpired` | A certificate that expires 70 seconds after startup and is not renewed: `certificate_expiring` at the second check, `certificate_expired` (`critical`) a minute later, logged at once as `ACME certificate expired`. Clients then get the expired certificate |
| `TestNotifyRetry` | The webhook answers `503`, then `502`: the failures are logged with the status and the response body, retried after 10 seconds and a minute, and the notification arrives with the third attempt, 70 seconds after the first |
| `TestNotifyFailure` | The webhook and the command (exit status 3, a message on standard error) always fail: each is tried three times, and the failure is logged with the response or the output, and the message that was not delivered |
| `TestNotifyTargetsAreIndependent` | The webhook does not answer: the command is still run at once, prismwaf keeps serving HTTPS for another domain, and stops at once on `SIGTERM` |
| `TestNotifyTestFlag` | `-acme-notify-test` with each webhook format and a command, over HTTP and HTTPS (a webhook with a certificate from an unknown CA fails, and works once the CA is trusted with `SSL_CERT_FILE`). A `403`, a refused connection and a failing command each make prismwaf exit with an error that names the target and the reason |
| `TestNotifySecretsAreNotLogged` | A webhook URL with a token in the path, a password and a key in the query: neither the test output, the startup log nor the failure logs contain them |
| `TestNotifyInvalidFlags` | prismwaf refuses to start with notification flags without `-acme-domains`, `-acme-notify-test` without a target, a webhook URL that is not `http(s)://`, an unknown format, or `-acme-notify-webhook-format` without `-acme-notify-webhook`; the URL is not repeated in the error. `-acme-notify-repeat` and `-acme-notify-rate-limit` are checked by the unit tests of `cmd/prismwaf` (`TestConfigValidate`): an invalid rate, a negative interval, and either without a target are refused |
| `TestLiveWebhook` | With `PRISMWAF_E2E_WEBHOOK`, sends a test notification to a real service, e.g. a Slack or Discord channel |

`TestLiveWebhook` is not run by default, because it needs a webhook URL:

```sh
PRISMWAF_E2E_WEBHOOK=https://hooks.slack.com/services/… PRISMWAF_E2E_WEBHOOK_FORMAT=slack \
  go test -tags e2e -run TestLiveWebhook -v ./e2e/
```

### Results

Run on 2026-11-15 on Linux (aarch64, 2 vCPUs) with Go 1.25.0:

| Test | Result | Time |
|------|--------|-----:|
| `TestACMECertificate` | Pass | 2.2s |
| `TestACMENotifyUnavailable` | Pass | 0.7s |
| `TestACMENotifyRateLimit` | Pass (2026-11-24, with the full E2E suite) | 7.1s |
| `TestACMENotifyCommandIsNotInjected` | Pass | 0.1s |
| `TestACMENotifyExpiring` | Pass | 60s |
| `TestACMERenewalAtStartup` | Pass | 65s |
| `TestACMENotifyExpired` | Pass | 120s |
| `TestNotifyRetry` | Pass | 70s |
| `TestNotifyFailure` | Pass | 70s |
| `TestNotifyTargetsAreIndependent` | Pass | 0.1s |
| `TestNotifyTestFlag` | Pass | 0.1s |
| `TestNotifySecretsAreNotLogged` | Pass | 0.1s |
| `TestNotifyInvalidFlags` | Pass | 0.1s |
| `TestLiveWebhook` | Not run (needs a webhook URL) | — |

The fast tests also passed 5 times in a row with `-race`. Measured
timings: a notification arrives within about 20 ms after the problem is
detected; with a webhook that fails twice, 70 seconds after the first
attempt; `certificate_expired` 60 seconds after `certificate_expiring`
(one check).

**Mutation check.** These changes to the code were each caught by the
tests, and the code was restored:

| Change | Failing tests |
|--------|--------------:|
| An overdue certificate reported at the first check again (the first bug below) | 2 |
| Targets served one after another again (the second bug below) | 1 |
| Expiry logged only an hour after the last warning again (the third bug below) | 1 |
| `-acme-notify-webhook-format` accepted without a webhook again | 1 |
| No `PRISMWAF_*` variables for the command | 6 |
| The CA's error appended to the command line (shell injection) | 1 |
| The webhook URL logged in full | 5 |
| The URL left in webhook connection errors | 3 |
| No retries | 2 |
| A worse problem not notified at once | 1 |
| The `slack` format sending the full event | 3 |
| The CA's reason left out of the notification's `error` | 1 |
| No rate limit; events overtaking held ones; the digest not counted in the next window; a digest with severity `info`; a single held notification sent as a digest; held notifications not logged at shutdown; no `PRISMWAF_HELD` (unit tests, 2026-11-24) | 1–2 each |
| `-acme-notify-repeat` ignored; `0` meaning the default instead of never; a negative interval accepted (unit tests, 2026-11-24) | 1 each |

The unit tests added with the fixes fail without them as well.

**Problems found and fixed:**

| Problem | Found by | Fix |
|---------|----------|-----|
| A cached certificate that was overdue for renewal at startup, e.g. after PrismWAF was stopped for some days, was reported as `certificate_expiring` (and logged as `ACME certificate not renewed yet`) at once, although the renewal started at the same moment and succeeded a few milliseconds later. A false alarm, followed a minute later by `certificate_recovered` | `TestACMERenewalAtStartup` | The first check after startup leaves overdue certificates to the renewal; they are reported at the next check if still not renewed. Expired certificates are not affected |
| Notifications were sent to the webhook and the command one after another. A webhook that did not answer delayed the command by up to about 100 seconds (three 10-second timeouts plus 70 seconds of retries) per notification, and the notifications behind it as well | `TestNotifyTargetsAreIndependent` | Each target has its own queue and worker |
| A certificate that expired less than an hour after the last `ACME certificate not renewed yet` warning was not logged as `ACME certificate expired` until that hour had passed, although it was notified at once | `TestACMENotifyExpired` | Expiry is logged at once, then hourly |
| `-acme-notify-webhook-format` without `-acme-notify-webhook` (e.g. with only a command) was silently ignored | `TestNotifyInvalidFlags` | It is now an error, like other options without the option they belong to |
| When the CA could not validate a domain, the notification's `error` was only the ACME library's generic `no viable challenge type found`; the CA's reason (e.g. `Timeout during connect`) was only in the log | `TestACMENotifyUnavailable` | `error` ends with `; validation:` and the CA's reasons |

**Findings that need no change:**

- Text from the CA reaches a command only through the environment and
  standard input, never the command line, so shell syntax in it is not
  run, even when the command uses the variable unquoted.
- On `SIGTERM`, a notification that is still being sent or retried is
  abandoned and logged as `notification failed` (`context canceled`);
  PrismWAF stops at once. Notifications are not kept across restarts, as
  documented in [Limitations](acme.md#limitations).

**Not covered:**

- The daily repetition of a notification and `certificate_recovered`,
  which need a day, or 10 to 60 minutes until the next attempt; the unit
  tests cover them with a fixed clock, including other
  `-acme-notify-repeat` intervals and `0` (`TestACMENotifyRepeat`), and
  the rate limit's windows, digests and shutdown (`TestRateLimit`,
  `TestDigestIsShortened`, `TestRunSendsDigests`).
- The 30-second timeout of commands, and the limit of 100 waiting
  notifications.
- Rate limit responses of the CA, RSA certificates, and a real CA such as
  Let's Encrypt's staging environment.
- A real chat service, unless `TestLiveWebhook` is run with a URL.

## Geo filtering

```sh
go test -tags e2e -run 'TestGeo' -v ./e2e/
```

The tests write their own country databases in the MaxMind DB format with
[`internal/geo/geotest`](../internal/geo/geotest), start prismwaf with
`-geo-db` and `-trusted-proxies 127.0.0.1`, and send requests that name
their client in `X-Forwarded-For`, from documentation addresses
(`203.0.113.0/24`, `198.51.100.0/24`, `2001:db8::/32`) mapped to
countries. Every request also claims `X-Prismwaf-Country: JP`, which
prismwaf must replace. The databases hold records in the GeoLite2 format,
GeoLite2 records with only a registered country, and IPinfo Lite records
(`country_code`, with `country` as a name); prismwaf reads them with the
same library as real databases, which also verifies them.

### What is tested (`e2e/geo_test.go`)

| Test | Checks |
|------|--------|
| `TestGeoAllow` | `-geo-allow jp,US,kr`: IPv4, IPv6 and IPv4-mapped clients from allowed countries reach the backend with their country in `X-Prismwaf-Country`, also from IPinfo's field; private, shared (`100.64.0.0/10`) and loopback addresses pass without a country. A country that is not allowed, a registered country only (`AU`) and an address that is not in the database (`XX`) get `403` with an event ID; the audit event has `reason` `geo`, the client, `country` and `geo.list`/`geo.client`. Further requests of a client, and of another address in the same IPv6 `/64`, get the same event ID and are logged only once |
| `TestGeoBlock` | `-geo-block CN,xx` with `-geo-exempt` for an IPv4 and an IPv6 network: other countries pass, blocked countries and `XX` get `403`, exempt clients pass and the backend still gets their country |
| `TestGeoDetectMode` | With `-mode detect`, a blocked country is forwarded with its country and logged with `action` `detect` |
| `TestGeoLookupOnly` | `-geo-db` alone blocks nothing, logs nothing and passes the country, `XX` for unknown |
| `TestGeoWithoutTrustedProxies` | Without `-trusted-proxies`, `X-Forwarded-For` is ignored: the loopback peer passes, and a reminder is logged at startup |
| `TestGeoComesFirst` | With `-rate-limit 2/1m`, a blocked country gets `403` from the country check for every request, also with an attack payload, and is never rate limited; a signature event and a rate limit event of another client carry its `country` |
| `TestGeoReload` | The database file is replaced by renaming, as `geoipupdate` does. A broken file is logged once as `cannot reload the GeoIP database; keeping the one in use` and the old database is kept; a valid file is loaded at the next check, within a minute, and the new country decides. Skipped with `-short` |
| `TestGeoStartup` | prismwaf refuses to start with a missing file, a CSV file, an ASN database, `UK` (with a hint to `GB`), a country name, `-geo-allow` with `-geo-block`, the options without `-geo-db`, `-geo-exempt` without a list, or an invalid exemption. An outdated database and an IPv4-only database are used with a warning; IPv6 clients are then `XX` |
| `TestGeoLiveDatabase` | With `PRISMWAF_E2E_GEO_DB`, a real database: `8.8.8.8` is `US`, a documentation address is `XX` |

`TestGeoLiveDatabase` needs a database file, e.g. from DB-IP:

```sh
curl -fsSL https://download.db-ip.com/free/dbip-country-lite-2026-11.mmdb.gz | gunzip > /tmp/country.mmdb
PRISMWAF_E2E_GEO_DB=/tmp/country.mmdb go test -tags e2e -run TestGeoLiveDatabase -v ./e2e/
```

The unit tests in `internal/geo` cover country codes, the lookup fields,
invalid files (empty, text, truncated, corrupt, ASN), the age warning,
reloading, every kind of private address, exemptions and the
once-a-minute audit events with a fixed clock.

### Results

Run on 2026-11-17 on Linux (aarch64, 2 vCPUs) with Go 1.25.0:

| Test | Result | Time |
|------|--------|-----:|
| `TestGeoAllow` | Pass | 0.2s |
| `TestGeoBlock` | Pass | 0.0s |
| `TestGeoDetectMode` | Pass | 0.0s |
| `TestGeoLookupOnly` | Pass | 0.0s |
| `TestGeoWithoutTrustedProxies` | Pass | 0.0s |
| `TestGeoComesFirst` | Pass | 0.2s |
| `TestGeoReload` | Pass | 120s |
| `TestGeoStartup` | Pass | 0.1s |
| `TestGeoLiveDatabase` | Pass with DB-IP IP to Country Lite 2026-11 | 0.1s |

With the real DB-IP database (8.5 MB), prismwaf loaded and verified it in
about 70 ms, it used about 8 MB of memory, and a check took about 0.4 µs.
A reload took effect 60 seconds after the file was replaced (one check).

**Mutation check.** These changes to the code were each caught by the
tests, and the code was restored:

| Change | Failing E2E tests | Failing unit tests |
|--------|--------------:|------:|
| The client's `X-Prismwaf-Country` kept | 3 | 1 |
| Private addresses looked up (and blocked as `XX`) | 2 | 2 |
| `-geo-exempt` ignored | 1 | 1 |
| No `registered_country` fallback | 2 | 2 |
| No IPinfo `country_code` | 1 | 1 |
| Unknown addresses without `XX` | 4 | 2 |
| Every blocked request logged | 2 | 2 |
| IPv6 clients counted per address instead of `/64` | 3 | 2 |
| Blocking in detection mode | 1 | 1 |
| No `country` in other audit events | 5 | 2 |
| Rate limits checked before the country | 1 | 3 |
| No check that the database has countries | 1 | 1 |
| Database not verified (truncated and corrupt files accepted) | 0 | 1 |
| Legacy codes such as `UK` accepted | 1 | 2 |
| Database never reloaded | 1 | 0 |
| A broken file replacing the database in use | 1 | 1 |

**Problems found and fixed during development:**

| Problem | Found by | Fix |
|---------|----------|-----|
| IPinfo Lite records have `country` as a name, not as a map with `iso_code`. Decoding a whole record failed on them, so every IPinfo address was unknown (`XX`) | Unit test `TestCountry` | Each field is read on its own, and a field of another type is skipped |

**Not covered:**

- Real MaxMind (GeoLite2, GeoIP2) and IPinfo files, which need an account;
  their record formats are covered by the test databases.
- `geoipupdate` itself, and a file replaced in place (not renamed) while
  prismwaf reads it; the unit tests cover truncated files.

### Performance

```sh
go test ./internal/geo -run '^$' -bench 'Country|Check'
go test ./internal/geo -run '^$' -bench OpenDB -benchtime 3x
go test ./internal/waf -run '^$' -bench MiddlewareGeo
PRISMWAF_BENCH_GEO_DB=/tmp/country.mmdb go test ./internal/geo -run '^$' -bench 'Country/real'
```

The benchmarks in `internal/geo` use a test database with 200,000 IPv4
and 20,000 IPv6 networks of 20 countries, written by `geotest`. Real
country databases have more networks, but the search tree has the same
depth, so a lookup costs about the same.

Run on 2026-12-01 on Linux (aarch64, 2 vCPUs) with Go 1.25.0, median
of 3 runs:

| Benchmark | Time | Allocations |
|-----------|-----:|------------:|
| `Country`, GeoLite2 record (`country`), same address | 0.20 µs | 2 |
| `Country`, `registered_country` only | 0.23 µs | 3 |
| `Country`, IPinfo record (`country_code`) | 0.43 µs | 9 |
| `Country`, IPv6 | 0.28 µs | 2 |
| `Country`, address not in the database | 0.01 µs | 0 |
| `Country`, a different network each time (CPU cache misses) | 0.84 µs | 2 |
| `Check`, private address (no lookup) | 0.03 µs | 0 |
| `Check`, allowed | 0.25 µs | 2 |
| `Check`, blocked, same client (event remembered) | 0.40 µs | 2 |
| `Check`, blocked, a new client each time (new event ID) | 0.77 µs | 4 |
| `Check`, blocked, new clients with 100,000 remembered | 0.79 µs | 4 |
| `Check`, blocked, 100 `-geo-exempt` networks | 0.73 µs | 2 |
| `CheckParallel` (2 goroutines), allowed / blocked / new clients | 0.15 / 0.23 / 0.89 µs | 2 / 2 / 4 |
| `MiddlewareGeo`, typical `GET` without geo filtering | 11.9 µs | 56 |
| `MiddlewareGeo`, with `-geo-allow`, allowed | 12.9 µs | 71 |
| `MiddlewareGeo`, with `-geo-allow`, blocked | 3.2 µs | 28 |
| `OpenDB` (read, verify, probes) of the test database (13 MiB, a record per network) | 244 ms | |

- Geo filtering adds about 1 µs to a request, under 10 % of the
  signature inspection of a typical `GET`. A blocked client costs a
  quarter of a request that passes, as it is rejected before the other
  checks.
- Allowed clients share no lock, so lookups scale with the CPUs. Blocked
  clients share the mutex of the audit events, held for well under a
  microsecond.
- 13 of the 15 extra allocations come from the signature inspection of
  the `X-Prismwaf-Country` header, which is added before it.
- IPinfo records are slowest, as `country` and `registered_country` are
  tried before `country_code`.
- Exemptions are searched one by one, but only for blocked clients:
  about 3 ns per network.
- Loading the database takes a few hundred milliseconds at most and only
  happens at startup and when the file changes. Verifying it decodes every
  record, and the test database repeats the record of each network, so
  it is slower than real ones. Lookups go on with the
  old database meanwhile. The real DB-IP database (8.5 MB) loaded in
  about 70 ms.

**Problems found and fixed:**

| Problem | Found by | Fix |
|---------|----------|-----|
| With 100,000 blocked clients remembered in the last minute, e.g. an attack from many IPv6 `/64` networks, every new blocked client searched the whole map for expired events while holding the lock: 1.0 ms per request, about 1,000 blocked requests per second for all clients together | `BenchmarkCheck/blocked,_new_clients,_full_event_map` | The full map is searched at most once per second (0.79 µs per request). Unit test `TestCheckEventsFull` |

**Not fixed:** bot protection (`internal/bot`) remembers its audit
events the same way and still searches a full map for every new client.

## API protection

```sh
go test -tags e2e -run 'TestGRPC|TestGraphQL|TestOpenAPI' -v ./e2e/
```

The gRPC tests run a real gRPC server and client
([grpc-go](https://github.com/grpc/grpc-go), test dependency only) with a
service that has every kind of call: unary, server streaming, client
streaming and bidirectional, in which the server answers each message at
once and the client waits for the answer before it sends the next one. The
service is described by a descriptor set that the test builds, as `protoc`
would. The server records every message it receives, so the tests check
that rejected messages never reach it. The gRPC-Web test uses an HTTP/1.1
backend that speaks gRPC-Web.

### What is tested (`e2e/grpc_test.go`, `e2e/api_test.go`)

| Test | Checks |
|------|--------|
| `TestGRPCUnary` | Over h2c on both sides: a clean call passes with its metadata; an attack in a field, a nested message and a repeated field gets `PermissionDenied` with the event ID, and the audit event has `match.location` `grpc` and the field (`[0].1`, `[0].2.1`, `[0].3`); an attack in the metadata is found in the header |
| `TestGRPCStreaming` | Server streaming; bidirectional streaming message by message, where an attack after the response has started ends the call with `PermissionDenied` in the trailers; client streaming with an attack in the third message. No attack reaches the backend, and blocked calls are not logged as backend errors |
| `TestGRPCDescriptor` | `-grpc-descriptor`: fields named in matches (`[0].filter.name`, `[0].tags[1]`), an unknown method and a message with a wrong wire type rejected (`unknown_method`, `invalid_message`), health checks allowed |
| `TestGRPCReflection` | Server reflection blocked by default, allowed with `-grpc-reflection` |
| `TestGRPCCompression` | gzip-compressed calls inspected; a compressed message of 100 KB of spaces (a "zip bomb" of about 130 bytes) and an uncompressed message over `-max-body` get `ResourceExhausted` |
| `TestGRPCModes` | Detection mode forwards and logs; a rate limit gives `ResourceExhausted`; a bot challenge gives `PermissionDenied` |
| `TestGRPCEngines` | Over HTTPS (HTTP/2 with TLS) with `-engine both`: a clean call passes the CRS, an attack in a message and a Shellshock payload in the metadata are blocked; `-engine crs` alone lets clean calls through |
| `TestGRPCWeb` | gRPC-Web, binary and Base64 (`grpc-web-text`), over HTTP/1.1: clean calls pass; an attack gets `grpc-status` 7 with the event ID |
| `TestGraphQL` | Limits of depth, aliases (alias batching of `login`) and batches, introspection and syntax errors give a GraphQL error with the event ID and `api` details; `GET`, `application/graphql` and persisted queries pass; an attack in an argument is found as `user(name)`, also in a `GET`; other paths are not affected |
| `TestGraphQLSchema` | `-graphql-schema`: unknown fields, missing arguments and unknown mutations rejected (`schema`); introspection allowed with `-graphql-introspection`; `application/graphql` passes the CRS |
| `TestGraphQLStartup` | Options without `-graphql-path`, an invalid path, a zero limit and an invalid schema are rejected at startup |
| `TestOpenAPI` | An OpenAPI 3.1 document with a base path: valid requests and the web site outside the API pass; an unknown path, a method, path and query parameters, missing credentials, an extra property (mass assignment), a negative price and a path variant are rejected with the operation in the event; detection mode only logs |
| `TestOpenAPIStartup` | Swagger 2.0, an invalid document and a missing file are rejected at startup |

The unit tests in `internal/openapi`, `internal/graphql` and
`internal/grpc` cover each check with more cases: OpenAPI 3.0 and 3.1
features, the router (conflicting parameter names, literal segments,
`HEAD`, CORS preflight), unsupported features and wrong examples; GraphQL
request forms, fragment cycles, a fragment bomb of 2^41 fields and the
deepest query that fits in the body limit; gRPC streams read in chunks of
every size, held-back bytes, decompression limits, `grpc-web-text` with
padding inside the stream, and protobuf decoding with and without a
schema, including a payload hidden in fields that decode as a message.

### Results

Run on 2026-11-18 on Linux (aarch64, 2 vCPUs) with Go 1.25.0 and grpc-go
1.84.0:

| Test | Result | Time |
|------|--------|-----:|
| `TestGRPCUnary` | Pass | 0.05s |
| `TestGRPCStreaming` | Pass | 0.03s |
| `TestGRPCDescriptor` | Pass | 0.03s |
| `TestGRPCReflection` | Pass | 0.05s |
| `TestGRPCCompression` | Pass | 0.03s |
| `TestGRPCModes` | Pass | 0.08s |
| `TestGRPCEngines` | Pass | 0.18s |
| `TestGRPCWeb` | Pass | 0.02s |
| `TestGraphQL` | Pass | 0.04s |
| `TestGraphQLSchema` | Pass | 0.19s |
| `TestGraphQLStartup` | Pass | 0.12s |
| `TestOpenAPI` | Pass | 0.11s |
| `TestOpenAPIStartup` | Pass | 0.10s |

The tests also passed three times with a prismwaf binary built with the
race detector (`GOFLAGS=-race GORACE=halt_on_error=1`).

**Before API protection**, the same gRPC tests failed against the
previous version: calls over h2c failed to connect, calls over TLS got
`502` because the backend was called over HTTP/1.1, bidirectional calls
hung until their deadline, blocked gRPC-Web calls got a text `403` that
clients cannot read, and an attack in a `grpc-web-text` call reached the
backend.

**Real documents.** Loaded and checked with requests, outside the E2E
tests:

| Document | Result |
|----------|--------|
| GitHub REST API, OpenAPI 3.0.3 and 3.1.0 (1281 operations, 11 MB) | Loaded in about 1 s, 60 MB; valid and invalid requests told apart; `GET` checks about 6 µs |
| Stripe API, OpenAPI 3.0.0 (612 operations, 6.6 MB) | Loaded in about 2 s, 33 MB; valid requests pass, an invalid `limit` and missing credentials are rejected |
| OpenAPI examples (Petstore 3.0, webhook 3.1) | Loaded; checks as expected |
| GitHub GraphQL schema (1879 types) | Loaded in 21 ms; real queries pass, an unknown field, a missing argument and a deep query are rejected, 6-15 µs per check |
| SWAPI GraphQL schema | Loaded; a misspelled field is rejected |
| Descriptor set from `protoc` 3.12 with imports (`Timestamp`, `Empty`), maps and `oneof` | Loaded; fields named in matches. Without `--include_imports`, a clear error |

**Mutation check.** Each of these changes was caught by the tests, and
the code was restored:

| Change | Failing E2E tests | Failing unit tests |
|--------|------------------:|-------------------:|
| Bytes of a message passed on before it is inspected | 1 | 2 |
| No limit on decompression | 0 | 1 |
| Unsupported compression passed through | 0 | 1 |
| `grpc-web-text` not decoded | 1 | 1 |
| A field that decodes as a message not inspected as a string | 0 | 1 |
| Wrong wire types accepted with a schema | 1 | 1 |
| Unknown fields not inspected | 0 | 1 |
| A message that is not protobuf not inspected | 0 | 1 |
| gRPC handling for methods other than `POST` | 0 | 2 |
| Reflection allowed by default | 1 | 2 |
| Health checks rejected with a schema | 1 | 1 |
| Rate limits mapped to `PermissionDenied` | 1 | 1 |
| No h2c to backends | 7 | 0 |
| No h2c listener | 7 | 0 |
| Aborted response not recovered | 1 | 0 |
| Status not sent in trailers after the response started | 1 | 0 |
| Blocked stream ended with an error the proxy logs | 1 | 0 |
| Bot challenge page sent to gRPC clients | 1 | 0 |
| CRS without the gRPC content types | 1 | 0 |
| GraphQL fragments counted once | 0 | 2 |
| Only the URL query of a GraphQL `POST` checked | 0 | 1 |
| Fields with an alias equal to their name counted as aliases | 1 | 1 |
| `__type` allowed | 0 | 1 |
| GraphQL arguments not inspected | 1 | 1 |
| No GraphQL error response | 2 | 1 |
| Case variants of the base path not checked | 0 | 1 |
| Semicolons in the query accepted | 0 | 1 |
| Unsupported OpenAPI features rejected | 0 | 1 |
| Credentials not checked | 1 | 2 |
| `HEAD` not checked against `GET` | 0 | 1 |
| Parameters before literal segments | 0 | 1 |
| Conflicting parameter names rejected | 0 | 1 |
| Wrong examples rejected | 0 | 1 |

**Problems found and fixed during development:**

| Problem | Found by | Fix |
|---------|----------|-----|
| GitHub's OpenAPI documents were rejected at startup, for wrong examples and for paths that differ only in parameter names | Loading the real documents | Examples and defaults are not checked; a router of PrismWAF's own accepts such paths and picks the one with the request's method |
| Every request to Stripe's API was rejected, because the validator does not support some of its parameter and body styles; and with the first error only, the other parameters were not checked | Real document | All errors are collected, and those about unsupported features are skipped |
| Parameters after a `;` in the query string were dropped by the parser, so they were not validated | Unit test | Query strings that do not parse are rejected |
| Go's protobuf decoder keeps a field with the wrong wire type as an unknown field instead of failing | `TestGRPCDescriptor` | Unknown fields with a number of the type are rejected |
| A nested message was matched as a whole, so the event named the message instead of the field | `TestGRPCUnary` | Fields are inspected before the whole value |

**Not covered:**

- Other gRPC implementations than grpc-go (e.g. Java, .NET), Envoy as a
  gRPC-Web backend, and `grpcurl`.
- Real GraphQL servers; the test backend accepts every request.
- OpenAPI documents with `$ref`s across many files, beyond the unit test.

## Business flow protection

```sh
go test -tags e2e -run 'TestFailureLimit|TestEnumerationLimit|TestBusinessFlow' -v ./e2e/
```

The tests run prismwaf in front of a small shop: a login form that
answers wrong passwords with `401`, orders by numeric ID (`404` for
others), a streaming endpoint and a protocol upgrade. prismwaf trusts
`127.0.0.1` as a proxy, so each request names its client in
`X-Forwarded-For`.

### What is tested (`e2e/abuse_test.go`)

| Test | Checks |
|------|--------|
| `TestFailureLimit` | A user who logs in 10 times is not limited; an attacker gets 5 wrong guesses, then `429` with `Retry-After: 180` and the event ID, also with the right password, which does not reach the backend; variants of the path (`/LOGIN`, `/login/`, `//login`, `/x/../login`, `;jsessionid`) share the event; other paths and clients are not affected; one `failure_limit` event with the rule, the client and `retry_after`; the startup log shows the default statuses |
| `TestFailureLimitStatuses` | A rule with `4xx` on `POST /api/orders/*`: `200` is not counted, `404` is; after two failures `429` with `Retry-After: 1`; a second later one more attempt is allowed, then the client is limited again |
| `TestEnumerationLimit` | Three orders requested again and again pass; the fourth distinct order gets `429` with `Retry-After: 3600`, also spelled `/API/Orders/…`, percent-encoded, with dot segments or `;` parameters; orders already seen stay available; an IPv6 `/64` counts as one client, another `/64` does not |
| `TestBusinessFlowModes` | Detection mode forwards every request and logs one `failure_limit` and one `enumeration` event; `-rate-limit-exempt` clients are never limited |
| `TestFailureLimitStreaming` | Under a failure limit, a server-sent event arrives before the response ends, and a protocol upgrade (`101`) works in both directions |
| `TestBusinessFlowStartup` | A rule without a window, an invalid status, a template without a parameter and a partial parameter segment are rejected at startup |

The unit tests in `internal/abuse` cover the syntax of the rules,
statuses and ranges, the windows of enumeration limits with a fixed clock,
IPv6, exemptions and the maximum number of clients, and those in
`internal/ratelimit` the counting of failures (`Check` and `Count`).
`internal/waf` tests that attacks blocked by PrismWAF are not counted, detection mode and a `401`
after `103 Early Hints`.

### Results

Run on 2026-11-19 on Linux (aarch64, 2 vCPUs) with Go 1.25.0:

| Test | Result | Time |
|------|--------|-----:|
| `TestFailureLimit` | Pass | 0.03s |
| `TestFailureLimitStatuses` | Pass | 1.15s |
| `TestEnumerationLimit` | Pass | 0.04s |
| `TestBusinessFlowModes` | Pass | 0.07s |
| `TestFailureLimitStreaming` | Pass | 0.02s |
| `TestBusinessFlowStartup` | Pass | 0.04s |

The whole E2E suite passed in 297 s, and these tests also passed three
times with a prismwaf binary built with the race detector. The previous
version rejects `-failure-limit` and `-enumeration-limit` as unknown flags.

**Mutation check.** Each of these changes was caught by the tests, and
the code was restored:

| Change | Caught by |
|--------|-----------|
| Every response counted as a failure | Unit, E2E |
| Status ranges without an upper bound | Unit |
| Only `401` as the default failure | Unit, E2E |
| No cap on failures counted while the client was limited | Unit |
| Checking a request counts it as a failure | Unit, E2E |
| Checking a request tracks a client without failures | Unit |
| Exempt clients counted | Unit, E2E |
| IDs already seen rejected | Unit, E2E |
| Paths not cleaned for enumeration | Unit, E2E |
| Enumeration windows that never end (before the clients are swept) | Unit |
| Exempt clients limited by enumeration | Unit |
| IPv6 clients counted by address instead of `/64` | E2E |
| Every rejected request logged | Unit, E2E |
| Method of an enumeration rule ignored | Unit |
| No maximum number of clients for enumeration | Unit |
| Responses not recorded | Unit, E2E |
| Responses of PrismWAF itself, e.g. blocked attacks, counted as failures | Unit, E2E |
| No `Unwrap` on the response writer (no upgrades) | E2E |
| Detection mode rejects | Unit, E2E |
| No audit event | Unit, E2E |
| `403` instead of `429` | Unit, E2E |
| `1xx` responses taken as the status | Unit |
| `-rate-limit-exempt` not passed on | E2E |
| Invalid statuses accepted | Unit |
| Templates without a parameter accepted | Unit, E2E |

**Not covered:**

- Real login forms and APIs; the test backend is a stand-in.
- Several prismwaf instances behind a load balancer, which count
  separately.

## Denial of service protection

```sh
go test -tags e2e -run 'TestIdleConnections|TestSlowBody|TestConnectionLimits|TestConcurrencyLimits|TestBan|TestDoSStartup' -v ./e2e/
```

The tests connect from several loopback addresses (`127.0.0.2`,
`127.0.0.3`, …), so that each client has an address of its own without
`-trusted-proxies`. Linux routes all of `127.0.0.0/8` to the loopback
interface.

### What is tested (`e2e/ddos_test.go`)

| Test | Checks |
|------|--------|
| `TestIdleConnections` | With `-read-header-timeout 1s`, connections that send nothing, `G`, the first 14 bytes of the h2c preface or incomplete headers are closed within 2 s; HTTP/1.1 keep-alive and h2c connections are reused after 1.5 s idle |
| `TestIdleConnectionsTLS` | A TLS connection without a handshake is closed; HTTPS requests on a reused connection work after 1.5 s idle |
| `TestSlowBody` | A body sent byte by byte gets `408` with `Connection: close` within 2.5 s and a `slow_request` event with the client; a 100 KB upload over 2 s at more than `-body-min-rate` passes |
| `TestSlowBodyGRPC` | A bidirectional gRPC stream that pauses for 1.5 s twice, longer than `-body-timeout` and `-read-header-timeout`, keeps working |
| `TestConnectionLimits` | `-max-conns-per-ip 2`: the third connection of an address is closed, another address is not limited; `-max-conns 4`: the fifth is closed; a closed connection makes room; the operational log names the reason; connections of a trusted proxy are not limited per address |
| `TestConcurrencyLimits` | With two slow requests of a client and one of another in progress, the client gets `429` with a `concurrency` event, everyone else `503` without an event ID and a warning in the log; after the slow requests, requests pass again |
| `TestBan` | `-rate-limit 2/1m -ban 3/1m -ban-duration 2s`: after three `429`, the client gets `403` with `Connection: close` and one `ban` event; its new connections are closed when accepted; another client is served; after 2 s the rate limit applies again |
| `TestBanJail` | `-rate-limit 10/1m -ban-jail "attacks:signature,crs=2/1m for 2s" -ban-max-duration 1h -ban-state ... -ban-admin-listen ...`: rate-limited requests do not count; two attacks ban, with a `ban` event of jail `attacks`; new connections of the banned client are closed; `GET /bans` lists it; the next ban lasts 4 s with `ban_count` 2; a ban by hand with `POST /bans` and an unban with `DELETE /bans` take effect; after a restart, the ban by hand is loaded from the file and the unbanned client is served |
| `TestDoSStartup` | Negative limits, an invalid `-ban`, `-ban-duration` without `-ban` or of zero, and a negative `-body-min-rate` are rejected at startup; so are invalid jails, a jail with an unknown reason, two jails of one name, a jail named like the one of `-ban`, a jail longer than `-ban-max-duration`, `-ban-state`, `-ban-admin-listen` and `-ban-max-duration` without jails, and a `-ban-state` in a missing directory |

The unit tests in `internal/ddos` check the listener against a Go
`http.Server` with h2c, as PrismWAF runs it, and with TLS; the limits of
connections, bans and requests in progress with exempt clients; and the
body timeout with slow, timely and pausing bodies, including a response
that takes longer than the deadline after the body. Their ban tests
(`internal/ddos/ban_test.go`) check the jail syntax, that jails count
their reasons only and the longest ban wins, the doubling of repeat
offenders' bans up to the maximum and when they are forgotten, bans by
hand and unbans, saving and loading the ban list (ended and exempt bans
dropped, invalid files refused, atomic files of mode `0600`), the saver
and the administration API. `internal/waf` tests the responses, the audit
events and detection mode, jails through the middleware and rejected gRPC
calls counting towards bans.

### Results

Run on 2026-11-20 on Linux (aarch64, 2 vCPUs) with Go 1.25.0:

| Test | Result | Time |
|------|--------|-----:|
| `TestIdleConnections` | Pass | 7.21s |
| `TestIdleConnectionsTLS` | Pass | 4.10s |
| `TestSlowBody` | Pass | 3.10s |
| `TestSlowBodyGRPC` | Pass | 3.09s |
| `TestConnectionLimits` | Pass | 2.37s |
| `TestConcurrencyLimits` | Pass | 0.05s |
| `TestBan` | Pass | 2.17s |
| `TestDoSStartup` | Pass | 0.12s |

The whole E2E suite passed in 317 s, and these tests also passed three
times with a prismwaf binary built with the race detector. The
[measurements of attacks](ddos.md#measurements) compare the previous
version with this one. The throughput of normal requests did not change
measurably (about 10,500 requests per second over keep-alive in both
versions, within the variation between runs).

**Before.** Against the previous version, a plain-text connection that
sent nothing or fewer than 14 bytes stayed open for more than 90 seconds
(measured with a client outside the tests); without the new listener,
`TestIdleConnections` fails.

**Mutation check.** Each of these changes was caught by the tests, and
the code was restored:

| Change | Caught by |
|--------|-----------|
| No deadline for the first bytes | Unit, E2E |
| Deadline not cleared after the h2c preface (h2c connections closed) | E2E |
| Deadline kept when net/http sets its own | E2E |
| Timed-out connection given a second timeout by net/http | E2E |
| No total connection limit | Unit, E2E |
| Clients without connections not forgotten | Unit |
| Connections not released when closed | Unit, E2E |
| Exempt addresses limited at accept | Unit |
| Trusted proxies limited per address | E2E |
| Banned clients' connections accepted | Unit, E2E |
| Bans that never end | Unit, E2E |
| Every rejection during a ban logged as a new ban | Unit |
| Jails counting every reason | Unit |
| The first jail over its rate banning instead of the longest | Unit |
| Counts not reset by a ban (a ban shorter than the window bans again after one rejection) | Unit, E2E |
| Rejections during a ban counted | Unit |
| Repeat offenders' bans not doubled | Unit, E2E |
| Strikes kept by `DELETE /bans` | Unit |
| Bans of now exempt clients loaded from the file | Unit |
| Rejected gRPC messages not counted | Unit |
| Clients banned in detection mode (for slow requests) | Unit |
| No maximum number of bans | Unit |
| No limit of requests in progress per client | Unit, E2E |
| No total limit of requests in progress | Unit, E2E |
| Exempt clients limited in requests in progress | Unit |
| Releasing a request twice counted twice | Unit, E2E |
| Excess of a client not ended by an allowed request | Unit |
| Body deadline not extended by the data received | Unit, E2E |
| Body deadline set again with the last bytes (requests canceled while the backend answers) | Unit |
| No body timeout | Unit, E2E |
| Body timeout for gRPC streams | E2E |
| `400` instead of `408` | Unit, E2E |
| Rejections not counted for bans | Unit, E2E |
| Banned requests without `Connection: close` | Unit, E2E |
| Requests in progress not released | Unit, E2E |
| Overload rejected in detection mode | Unit |
| No `concurrency` event | Unit, E2E |
| No listener | Unit, E2E |

Two changes were not caught and are equivalent or not tested: clearing the
body deadline at its end is also done by net/http (the code stays, as it
must not set the deadline again with the last bytes), and responses with
`500` (CRS engine errors) counted for bans, which the tests cannot
provoke.

**Problems found and fixed during development:**

| Problem | Found by | Fix |
|---------|----------|-----|
| Since h2c was enabled for gRPC, Go's `net/http` read the beginning of plain-text connections without a deadline: connections that sent nothing were never closed | Measuring idle connections against the previous version | The listener sets a deadline until the server sets its own or the h2c preface has arrived |
| After the first-byte timeout, net/http gave the connection a second header timeout, doubling the time | Measurement (6 s instead of 3 s) | A connection whose first-byte timeout passed fails at once |
| A client overloading PrismWAF on its own got `503` without an event instead of `429` | Unit test | The limit of the client is checked before the total |
| Setting the body deadline again with the last bytes of the body made net/http cancel the request while the backend was answering | Unit test, after simplifying the code | The deadline is not extended at the end of the body |

**Not covered:**

- Attacks from many addresses at once; the measurements use one or two
  attacking addresses on the same machine.
- Network-level attacks (SYN floods, bandwidth), which PrismWAF cannot
  stop.

## Deployment options

```sh
go test ./prismwaf ./cmd/prismwaf                                  # library, environment variables, probes
go test -tags e2e -run 'TestEnvironment|TestProbes' -v ./e2e/
```

### What is tested

| Test | Checks |
|------|--------|
| `TestEnvironmentConfig` (E2E) | Options from `PRISMWAF_*` variables: the engine, two path rate limits in one variable on separate lines; `-mode block` on the command line wins over `PRISMWAF_MODE=detect` |
| `TestEnvironmentErrors` (E2E) | A misspelled variable and an invalid value stop PrismWAF with the variable's name; an option set by a variable is validated like a flag (`-ban-duration requires -ban`) |
| `TestProbes` (E2E) | `/readyz` and `/healthz` on `-probe-listen` answer `200`, other paths `404`; `/healthz` on `-listen` is forwarded to the backend; after `SIGTERM` with a request in progress, `/readyz` answers `503` and `/healthz` `200`, the request completes, and the probes stop when the process exits |
| `TestApplyEnv`, `TestApplyEnvErrors` (unit) | Names, precedence of the command line, lines of repeatable flags, comma lists, booleans, durations, empty variables, unknown variables, invalid values |
| `TestProbes`, `TestHealthcheck`, `TestHealthcheckURL` (unit) | Answers of the probes before and after start; exit statuses of `prismwaf healthcheck`; its default URL from `PRISMWAF_PROBE_LISTEN` |
| `prismwaf` package (unit) | Each engine blocks SQL injection and XSS in the body with `403` and passes normal requests and bodies unchanged; detection mode; the body size limit; path rate limits shared by two handlers of one WAF, per client from `X-Forwarded-For` of a trusted proxy, with exempt clients; invalid options; the package examples. Geo filtering (`TestGeo`, `TestGeoLookupOnly`): the country in `X-Prismwaf-Country`, also from `X-Forwarded-For` of a trusted proxy, forged values (also with `_`) replaced or removed, other countries `403` with a `geo` event, `XX` for unknown addresses. Bot protection (`TestBot`, `TestBotDetect`, `TestBotVerify`): a browser passes with its score and forged headers replaced; curl gets the challenge page, posts the solution to `/.prismwaf/challenge` and passes with the cookie; exempt paths; detection mode; a fake Googlebot is detected unless `DisableVerify`. `TestProtectionOptionErrors`: 12 invalid geo and bot options |
| `examples/library-protections` (unit) | The guide's example program: a browser from an allowed country gets the localized page with its score, a blocked country `403`, curl the challenge page, the exempt API `200` also for curl and an AI crawler, an AI crawler on a page `403`, forged `X-Prismwaf-Country` replaced; in detection mode nobody is blocked and the handler asks curl for more at sign-up; invalid settings stop it |
| `TestTempDirNotWritable` (unit) | Without a writable temporary directory, the CRS fails with an error that says what to do |

### Results

Run on 2026-11-22 on Linux (aarch64, 2 vCPUs) with Go 1.25.0 and Docker 27.4.1:

| Test | Result | Time |
|------|--------|-----:|
| `TestEnvironmentConfig` | Pass | 0.07s |
| `TestEnvironmentErrors` | Pass | 0.02s |
| `TestProbes` | Pass | 0.27s |

The whole E2E suite passed in 310 s, and the unit tests passed with the
race detector.

**Containers.** Checked by hand with Docker, as the tests do not run it:

| Setup | Result |
|-------|--------|
| The application and PrismWAF in two containers sharing one network namespace, as in a pod; configured only with variables | Normal requests `200`, SQL injection `403`, path rate limit `429`; probes on port 9090 |
| The same with `--read-only`, `--tmpfs /tmp`, `--cap-drop ALL`, `no-new-privileges`, bot protection and the key from a mounted file, as in `examples/kubernetes/sidecar.yaml` | `curl` on a page challenged (`403`), on an exempt API path `200`, a browser `200`; a 100 KB JSON body `200` |
| `--read-only` without a writable `/tmp`, with the CRS | Exits with "the temporary directory must be writable" |
| `docker stop` | Exit status 0 within 0.2 s |
| `examples/compose/compose.yaml` | PrismWAF `healthy` after the first health check; `200` and `403` as expected |
| The Docker command of the README | Requests forwarded to the example backend on the host |
| Memory after startup and 300 requests | 8 MiB with the built-in signatures, 36 MiB with `-engine both` |

The Kubernetes manifest was checked for valid YAML but not applied to a
cluster.

**Mutation check.** Each of these changes was caught by the tests, and
the code was restored:

| Change | Caught by |
|--------|-----------|
| Variables override the command line | Unit, E2E |
| Unknown variables ignored | Unit, E2E |
| Repeatable flags not split into lines | Unit, E2E |
| Options from variables not validated as given | E2E |
| `/readyz` still `200` while shutting down | E2E |
| Probe listener stopped before requests in progress finish | E2E |
| Library: `Mode` ignored | Unit |
| Library: `RateLimitExempt` ignored | Unit |
| Library: `TrustedProxies` ignored | Unit |
| Library: no CRS with `EngineCRS` | Unit |
| Library: `MaxBodySize` ignored | Unit |
| Library: `Geo` or `Bot` not passed to the middleware | Unit |
| Library: `GeoOptions.Allow` or `Exempt` ignored | Unit |
| Library: `BotOptions.ChallengeScore`, `Difficulty`, `Exempt` or `BlockCategories` ignored | Unit |
| Library: `DisableVerify` inverted | Unit (`TestBotVerify`, added after this change survived) |
| No check of the temporary directory (Coraza's error) | Unit |
| `prismwaf healthcheck` succeeds on any status | Unit |

**Problems found and fixed during development:**

| Problem | Found by | Fix |
|---------|----------|-----|
| With a read-only root file system, the CRS did not start: Coraza requires a writable temporary directory, and its error suggests rebuilding it with a build tag | Running the image as in the Kubernetes example | A clear error at startup; the examples mount a small writable `/tmp` |
| The image has no shell or `curl` for a Docker health check | Writing the Compose example | `prismwaf healthcheck` and a `HEALTHCHECK` in the image |

## Rate limit alerts

```sh
go test ./internal/alert ./internal/notify ./internal/waf ./cmd/prismwaf
go test -tags e2e -run 'TestRateLimitAlert|TestBotAlerts|TestAPIAlerts' -v ./e2e/
```

### What is tested

| Test | Checks |
|------|--------|
| `TestRateLimitAlerts` (E2E) | `-rate-limit 2/1m` with all three thresholds over 4-second windows, a webhook and a command; two clients behind a trusted proxy send 5 requests each and get `429` from the third. Alerts arrive in order at both targets: the first client at its third rejection, the number of clients at the second client's first, the requests at the sixth rejection, then the second client; with `metric`, `client`, `count`, `threshold`, `window`, `top_clients`, `top_rules`, the message and the `PRISMWAF_*` variables. A quiet window resolves the requests and clients alerts, single clients only in the log. No other notification follows. The startup log names the thresholds |
| `TestBotAlerts` (E2E) | `-bot-protection -bot-block-score 80` with all three `-alert-bot-*` thresholds over 4-second windows, a webhook and a command. A browser sends 3 requests (not counted), curl 3 (challenged) and a browser User-Agent without browser headers 3 (blocked). Alerts arrive in order at both targets: curl's client at its third challenge, the number of clients, the requests at the sixth, then the second client; with the causes `challenge: automation` and `block: browser`, the message and `PRISMWAF_CLIENT`. A quiet window resolves them with `bot_alert_resolved` |
| `TestAPIAlerts` (E2E) | `-graphql-path /graphql -graphql-max-depth 2` with all three `-alert-api-*` thresholds over 4-second windows, a webhook and a command. A valid query and an attack in an argument (a signature match) do not count; two clients behind a trusted proxy each send two deep queries and an introspection query. Alerts arrive in order at both targets: the first client at its third rejection, the number of clients, the requests at the sixth, then the second client; with the violations `graphql: depth` and `graphql: introspection`, the message and `PRISMWAF_CLIENT`. A quiet window resolves them with `api_alert_resolved` |
| `TestRateLimitAlertFlags` (E2E) | `-alert-test` with a command and no threshold sends a `test` event and exits; alerts without rate limits, an invalid threshold, a target without a threshold, `-alert-notify-rate-limit` without a target, `-alert-bot-*` without `-bot-protection`, an invalid bot threshold, `-alert-api-*` without API protection and an invalid API threshold are refused |
| `internal/alert` (unit, fixed clock) | Each threshold: the alert as soon as it is reached, its message with the time since the first rejection, top 5 clients and rules (ties by name), no repetition while over the threshold in later windows, resolution by a whole window below it with its duration, total and peak, a new alert after that; a client alert per client, ended silently; at most 10,000 clients per window; invalid thresholds; alerts without a notifier; the events, messages and log lines of bot alerts (`KindBot`) and API alerts (`KindAPI`); an invalid kind |
| `TestRateLimit` in `internal/waf` (unit) | Every request over a rate limit is recorded, not only the first of an excess, in block and detect mode |
| `TestBotProtection` in `internal/waf` (unit) | Every challenged or blocked request is recorded for the bot alerts, also the second challenge that has no audit event of its own, in block and detect mode; browsers are not |
| `TestAPIAlerts` in `internal/waf` (unit) | GraphQL and gRPC reflection violations are recorded with their protocol and violation, in block and detect mode; valid queries and signature matches in arguments are not; two addresses of an IPv6 `/64` count as one client |
| `TestConfigValidate` in `cmd/prismwaf` (unit) | The option combinations above, invalid webhooks and formats |
| `TestCommandEnvOfAlerts` in `internal/notify` (unit) | The `PRISMWAF_*` variables of alerts, and none of them for certificate events |

`BenchmarkRateLimited` measures the cost of recording a rejected request
with all thresholds enabled and many clients: about 200 ns and no
allocation per request on 2 vCPUs, so alerts do not slow down rejecting a
flood.

### Results

Run on 2026-11-25 on Linux (aarch64, 2 vCPUs) with Go 1.25.0:

| Test | Result | Time |
|------|--------|-----:|
| `TestRateLimitAlerts` | Pass | 15s |
| `TestRateLimitAlertFlags` | Pass | 0.1s |
| `TestAPIAlerts` (2026-12-02) | Pass | 8s |

The whole E2E suite passed in 339 s, and the unit tests passed with the
race detector, except `TestUnreachableBackendIsRetriedAfterFailTimeout` in
`internal/proxy` once; it waits 100 ms for a 50 ms timeout and passed 30
times in a row on its own. It is not affected by this feature.

**Mutation check.** These changes to the code were each caught by the
tests, and the code was restored:

| Change | Failing tests |
|--------|--------------:|
| An alert repeated in each window while over the threshold | 1 |
| Alerts never resolved | 2 |
| Windows twice as long | 2 |
| Clients counted as requests | 1 |
| A client alerted at every rejection over its threshold | 1 |
| A client never alerted again after its alert | 1 |
| More than 5 top clients and rules | 1 |
| Top clients and rules in the wrong order | 4 |
| IPv4 clients shown with `/32` | 4 |
| No limit on the clients of a window | 1 |
| Time measured from the start of the window instead of the first rejection | 1 |
| Rejected requests of later windows not added to the total | 1 |
| The middleware not recording rejections | 1 |
| Only the first rejection of an excess recorded | 1 |
| Alerts accepted without rate limits | 1 |
| A target accepted without a threshold | 1 |
| No `PRISMWAF_COUNT` for commands | 1 |

**Problems found and fixed during development:**

| Problem | Found by | Fix |
|---------|----------|-----|
| The time in alerts was measured from the start of the window, which has nothing to do with the attack, and a burst read "within 0s" | `TestRateLimitAlerts` | Measured from the first rejected request; "less than a second" for shorter times |
| The resolution of a clients alert reported "N clients in total", the sum of the windows, in which the same clients count several times | Review of the documentation | It reports the most clients of a window |

## Event details

```sh
go test ./internal/audit ./internal/waf ./prismwaf
go test -tags e2e -run 'TestEventDetails' -v ./e2e/
```

### What is tested

| Test | Checks |
|------|--------|
| `TestEventDetails` (E2E) | By default, an SQL injection gets the usual `403` without a reason, and its audit event has `rule.description` and the exact `message`; nothing in the operational log. With `-engine both -block-details -log-events`: a startup warning; the response names the category, the query string and rule `SQLI-001` but not the matched data; a `security event` log line with the event ID, action, reason, rule, category, location and message. A scanner's User-Agent detected only by the CRS: the reason and message name rule 913100 with the CRS rule message and anomaly score, and quote only the matched text (`sqlmap`), not Coraza's "Matched Data: … found within …". A request over a rate limit gets no reason |
| `TestDescribe` in `internal/audit` (unit) | The message and public reason of each kind of event: signatures in a JSON body field and Base64-decoded data, in detection mode; a header with control characters and data over 120 bytes (escaped, shortened); CRS with and without an attack rule; too large bodies; API, rate and failure limits, bots and countries, which have no public reason |
| `TestEventDetails`, `TestBlockDetailsGraphQL` in `internal/waf` (unit) | The response body with and without `BlockDetails`; the log line only with `LogEvents`; the reason in the message and `extensions.reason` of GraphQL errors |
| `TestDefaultSignaturesHaveDescriptions` in `internal/waf` (unit) | Every built-in signature has a description |
| `TestBlockDetails` in `prismwaf` (unit) | `Options.BlockDetails` and `Options.LogEvents` of the library |

### Results

2026-11-30, Linux arm64, Go 1.25.0:

| Test | Result | Time |
|------|--------|-----:|
| `TestEventDetails` | Pass | 0.1s |

The short E2E suite (`-short`) passed in 86 s, and the unit tests passed
with the race detector.

| Problem | Found by | Fix |
|---------|----------|-----|
| A CRS event with only a rule that rejects on its own (e.g. 200002, an unparsable body) read "Attack, OWASP CRS rule …" | `TestDescribe` | "rejected by OWASP CRS rule …" |
| CRS messages quoted Coraza's whole "Matched Data: X found within VARIABLE: value" | `TestEventDetails` (E2E) | Only X is quoted; `match.data` keeps the full text |

## Caching

```sh
go test -race ./internal/cache
go test -tags e2e -run 'TestCache' -v ./e2e/
```

### What is tested

| Test | Checks |
|------|--------|
| `TestCache` (E2E) | `-cache -cache-path /static/* -cache-admin-listen`, with a backend that counts its requests: a `public` response is `MISS`, then `HIT` with `Age` and its headers, `304` for its `ETag`, also served to a client with a cookie; other paths are `BYPASS`. An attack on a cached URL (in a header and in the query) is blocked by the WAF and logged. A response without `public` is neither stored for nor served to clients with a cookie; a response with `Set-Cookie` is never stored. 10 concurrent requests for a missing slow response make one backend request, the other 9 are `HIT`. The admin listener's counts and purges of a path and of everything; the main listener does not serve them; the startup and purge log lines |
| `TestCacheWithRateLimit` (E2E) | With `-rate-limit 3/1m`, requests served from the cache count: the fourth gets `429`; the backend got one request |
| `TestCacheStaleAndCompress` (E2E) | `-cache -cache-compress -cache-stale-if-error 1h` with a real backend and `max-age=1`: a JavaScript response is sent gzip compressed (under a quarter of its size) and in full without `Accept-Encoding`; after expiry, the backend's `304` gives `REVALIDATED`; a `stale-while-revalidate` response is `STALE` and then `HIT` with the response fetched in the background; with the backend stopped, the expired response is `STALE` instead of `502`, and an uncached path gets `502` |
| `TestCacheFlags` (E2E) | `-cache-*` (also `-cache-compress`) without `-cache`, an invalid size, a largest response over the cache size, a relative path and a negative stale time are refused |
| `internal/cache` (unit, fixed clock) | Lifetimes from `s-maxage`, `max-age`, `Expires` and `Date`, less `Age`, in any case; no storing for `no-store`, `private`, `no-cache`, `Set-Cookie`, `Vary: *`, no lifetime, other statuses; `POST`, `Range`, `Upgrade` and other paths bypass; a backend's `X-Cache` is replaced; the credential rules for `Cookie` and `Authorization`; `Vary` variants and a change of `Vary`; `HEAD`; `If-None-Match` (weak, lists, `*`) and `If-Modified-Since` on hits and misses, without conditions sent to the backend; the largest response and eviction of the least recently used; incomplete responses and panics store nothing and release the waiting requests; concurrent requests; purges and the admin handler; event streams are flushed and connections can be hijacked through the cache; sizes. Expired responses (`stale_test.go`): revalidation with the stored `ETag`, `304` with the client's conditions, a changed response, a `304` that now says `no-store` and a replacement that may not be stored remove it; `stale-while-revalidate` from the response, from the option and the response over the option, with the background fetch, and `must-revalidate`; `stale-if-error` for `502`, without the error's headers, not for a client with a cookie and a response that is not shared, for concurrent waiting requests with one backend request, its end, `stale-if-error=0` over the option; gzip for `Accept-Encoding` with `q` values and `*`, `Vary`, weak `ETag`, `304`, `HEAD`, and no compression for small, image, already encoded or `no-transform` responses or without the option |
| `TestConfigValidate` in `cmd/prismwaf` (unit) | The `-cache-*` option combinations |

**Mutation check.** Each of these changes was caught by the unit tests:
serving a stored response to a request with credentials, storing a
response to such a request, storing responses with `Set-Cookie` or
`private`, storing incomplete responses, caching `Range` requests,
serving expired responses, sending the conditions to the backend on a
miss, no size limit; and for expired responses and compression: serving
stale despite `must-revalidate`, serving a stale response that is not
shared to a client with a cookie, leaving the error response's headers,
serving stale after the stale-if-error time, not sending the validators,
keeping a response the backend replaced or now marks `no-store`, letting
waiting requests ask the backend again, ignoring `q=0`, no `Vary`, a
strong `ETag` on the compressed copy, ignoring `no-transform`.

### Results

2026-12-04, Linux arm64, Go 1.25.0:

| Test | Result | Time |
|------|--------|-----:|
| `TestCache` | Pass | 0.6s |
| `TestCacheWithRateLimit` | Pass | 0.1s |
| `TestCacheFlags` | Pass | 0.1s |
| `TestCacheStaleAndCompress` (2026-12-05) | Pass | 3.4s |

| Problem | Found by | Fix |
|---------|----------|-----|
| A backend's own `X-Cache` header would have been sent as a second value next to PrismWAF's | Review while writing `TestBypass` | `X-Cache` is set when the response starts, replacing the backend's |
| Storing a response over the only stored variant of a URL lost the new one from the index, so it was never served (only hit when two requests stored the same URL; with revalidation, on every refresh) | `TestRevalidate`, `TestStaleWhileRevalidate` | The index entry of the URL is set again after the old response is removed |

## Security review

2026-12-06: a review of the request path (signatures, CRS, API
protection, bot protection, rate limits and bans, geo filtering, the
proxy, the cache, ACME and TLS) for ways around the WAF, denial of
service and information leaks, with probes for each suspicion.

```sh
go test -race -run 'TestCompressedBody|TestStripInternalHeaders' ./internal/waf
go test -tags e2e -run 'TestInternalHeaders|TestCompressedRequestBody' -v ./e2e/
```

### Findings and fixes

| Finding | Impact | Fix | Tests |
|---------|--------|-----|-------|
| A client could send `Connection: X-Prismwaf-Bot-Score` (or another PrismWAF header): Go's reverse proxy removes the headers named in `Connection`, after PrismWAF set them | The backend did not get the bot score, category, verified flag or country, e.g. to skip its own checks for a bot | The `X-Prismwaf-*` names are removed from `Connection` before anything else | `TestStripInternalHeaders`, `TestInternalHeaders` (E2E) |
| `X-Prismwaf-*` headers sent by clients were passed on when geo filtering or bot protection was off, and spellings with `_` always | A backend that reads `X-Prismwaf-Bot-Verified` or `X-Prismwaf-Country` could be lied to, e.g. while a feature is turned off, or by a server that treats `_` as `-` | All `X-Prismwaf-*` request headers, also with `_`, are removed first | same |
| A gzip or deflate compressed request body was inspected compressed by the built-in signatures (the CRS rejects `Content-Encoding` with rule 920450) | An attack in the body passed, if the backend decompresses request bodies | Bodies are decompressed for inspection within `-max-body`; other encodings get `415`, broken ones `400` | `TestCompressedBody`, `TestCompressedBodyCRS`, `TestCompressedRequestBody` (E2E) |
| Bot protection swept its full map of 100,000 audit events, and the cache of 10,000 bot verifications, for every new client, and the ban list for every strike when full, under a lock | CPU denial of service by many addresses (e.g. an IPv6 range): 0.92 ms per request, during which all requests waited (as was fixed for geo filtering) | At most one sweep per second | A benchmark of new clients with a full event map: 924,252 ns/op before, 5,784 ns/op after |

### Checked without findings

- **Client address:** `X-Forwarded-For` and `X-Forwarded-Proto` are only
  used from `-trusted-proxies`, read from the right; the proxy replaces
  `X-Forwarded-Host`, so it cannot poison the cache.
- **CRS:** arguments over the limit are rejected rather than skipped;
  parse errors and engine errors fail closed; a UTF-16 JSON body and
  multipart bodies with payloads are blocked by both engines.
- **Bodies:** over `-max-body` → `413`; a
  GraphQL query nested 30,000 levels deep is rejected in 7 ms.
- **Bot protection:** challenges and clearance cookies are HMAC signed
  and bound to the client address (IPv6 `/64`) and User-Agent, compared in
  constant time; the redirect after a challenge only goes to paths on the
  same site; verified bots need forward-confirmed reverse DNS; the CAPTCHA
  provider's answer is size and time limited.
- **ACME:** only `-acme-domains` get certificates (no certificate requests
  for any SNI name), failures back off, the cache is `0700`/`0600`;
  `acme-tls/1` connections that skip the client certificate check of
  mutual TLS cannot send requests.
- **Information:** block pages only have the event ID unless
  `-block-details`; credentials are masked in audit events; the cache and
  probe listeners are separate from the main listener.
