# PrismWAF

PrismWAF is a Web Application Firewall written in Go. It comes in two
forms, built from the same rules and producing the same responses and
audit events:

| | **Reverse proxy** | **Go middleware** |
|-|-------------------|-------------------|
| For | Any application, in any language (PHP, Ruby, Python, Node.js, Java, Go, ...) | Go applications built on `net/http` |
| How | The `prismwaf` binary or container image runs in front of your backend | `import "github.com/cmc-labo/prism-waf/prismwaf"` and wrap your handler |
| Changes to your application | None | A few lines of Go |
| Extra process and network hop | One | None |
| Protections | All of them | The core: signatures, CRS, rate limiting, geo filtering, bot protection, audit log |
| Get started | [Quick start: reverse proxy](#reverse-proxy-any-language) | [Quick start: Go middleware](#go-middleware) |

**Which one?** Use the reverse proxy if your application is not written
in Go, or if you need the protections only it offers (marked *proxy*
below). Use the middleware if a Go service should protect itself
without another process, e.g. on a platform where you cannot put
anything in front of it. You can start with the middleware and move to
the proxy later: the options map to the same flags. See
[Library or proxy](docs/library.md#library-or-proxy) for the full
comparison.

## Features

Features marked *proxy* are available only in the reverse proxy; all
others work in both forms.

### Attack detection

- **Built-in signatures**: SQL injection, XSS, path traversal, command
  injection, Log4Shell and XXE, with decoding that defeats encoding tricks
  ([details](docs/detection.md))
- **OWASP Core Rule Set v4**: run through the embedded
  [Coraza](https://coraza.io/) engine, instead of or alongside the
  signatures ([details](docs/crs.md))
- **API protection** (*proxy*): OpenAPI validation, GraphQL limits, gRPC
  message inspection; JSON and XML values are inspected one by one
  ([details](docs/api-protection.md))

### Abuse and traffic control

- **Rate limiting**: per client, overall and per path
  ([details](docs/rate-limiting.md))
- **Denial of service protection** (*proxy*): slow-client timeouts,
  connection and concurrency limits, load shedding
  ([details](docs/ddos.md))
- **Bans** (*proxy*): fail2ban-style jails, repeat offenders, a ban list
  kept across restarts and an admin API ([details](docs/bans.md))
- **Business flow protection** (*proxy*): limits on failed logins, code
  guessing and ID enumeration ([details](docs/business-logic.md))
- **Bot protection**: bot scoring, proof-of-work challenges, verified
  search engines; CAPTCHA challenges (*proxy*)
  ([details](docs/bot-protection.md))
- **Geo filtering**: allow or block countries with a GeoIP database
  ([details](docs/geo-filtering.md))

### Operations

- **Detection mode and audit log**: log instead of block while tuning;
  JSON Lines events ([details](docs/audit-log.md))
- **Load balancing** (*proxy*): round-robin or least-connections, health
  checks ([details](docs/load-balancing.md))
- **Caching** (*proxy*): serve cacheable responses from memory like a CDN
  node ([details](docs/caching.md))
- **HTTPS** (*proxy*): TLS termination, HTTP/2, mutual TLS
  ([details](docs/https.md)) and Let's Encrypt certificates
  ([details](docs/acme.md))
- **Deployment**: reverse proxy, container or sidecar
  ([details](docs/deployment.md)), or Go `net/http` middleware
  ([library guide](docs/library.md))

In the reverse proxy, alerts by webhook or command are available for rate
limits, API rejections, bot challenges and certificate expiry.

## Demo

![PrismWAF lets a normal search through, blocks SQL injection and other
attacks with 403 Forbidden, rate limits logins and logs each block as
JSON](docs/demo.gif)

*A normal request passes, SQL injection gets `403 Forbidden`. Try it
yourself with the [Docker Compose demo](#try-the-demo).*

## Detection

Measured on 267 attack payloads and 220 legitimate values, each in a
query parameter, a form field and a JSON field:

| Engine | Attacks blocked | SQL injection | XSS | Legitimate requests blocked |
|--------|----------------:|--------------:|----:|----------------------------:|
| Built-in signatures (default) | 84.5 % | 68.3 % | 98.8 % | 0.0 % |
| OWASP CRS, paranoia level 1 | 92.7 % | 95.2 % | 98.8 % | 0.9 % |
| OWASP CRS, paranoia level 2 | 96.1 % | 98.8 % | 98.8 % | 11.4 % |
| Built-in + CRS level 1 (`-engine both`) | 97.7 % | 98.8 % | 100 % | 0.9 % |

See [Security testing](docs/security-testing.md) for the method, results
by attack type, what each engine misses, and fuzzing.

## Performance

Measured on one ARM64 CPU core with mixed traffic (60 % page `GET`s,
25 % searches, 10 % JSON API calls, 4 % form posts, 1 % attacks):

| Ruleset | Throughput | CPU per request | Peak memory |
|---------|-----------:|----------------:|------------:|
| Go reverse proxy, no inspection (baseline) | 27,900 req/s | 0.035 ms | 14 MiB |
| Built-in signatures (default) | 6,700 req/s | 0.15 ms | 28 MiB |
| Built-in, every protection on | 6,000 req/s | 0.16 ms | 31 MiB |
| OWASP CRS, paranoia level 1 | 470 req/s | 2.1 ms | 67 MiB |
| OWASP CRS, paranoia level 2 | 270 req/s | 3.7 ms | 66 MiB |

At a light load, the built-in signatures add under 1 ms of median latency
over a plain Go proxy. The CRS costs 7 to 100 times as much CPU, growing
with the number of arguments, so large JSON bodies are its expensive case.
On several cores, expect roughly cores ÷ CPU per request. See
[Performance](docs/performance.md) for latency percentiles, other traffic
patterns, memory, sizing and tuning.

### Compared with ModSecurity

Against ModSecurity v3 (nginx) with the same OWASP CRS, on the same core
and traffic:

| | PrismWAF, CRS PL1 | ModSecurity v3, CRS PL1 |
|---|---:|---:|
| Attacks blocked | 92.7 % | 92.7 % |
| Legitimate requests blocked | 0.9 % | 0.9 % |
| Mixed traffic, max throughput | 434 req/s | 182 req/s |
| CPU per mixed request | 2.3 ms | 5.5 ms |
| Peak memory, typical traffic | 59-67 MiB | 31-34 MiB |

Same detection, payload by payload; PrismWAF needs 2 to 3 times less CPU,
ModSecurity about half the memory. See
[Comparison with ModSecurity](docs/modsecurity-comparison.md).

Against Coraza's own `net/http` middleware with the same CRS (PrismWAF
runs the CRS with Coraza), detection and CPU time are the same; PrismWAF
rejects attacks hidden after more than 1,000 arguments, which Coraza's
middleware lets through, and bounds the memory of concurrent inspections.
See [Comparison with Coraza](docs/coraza-comparison.md).

Against nginx alone, without a WAF module: nginx forwarded every attack of
the test corpus (PrismWAF's built-in signatures block 84.5 %, with the CRS
97.7 %), at 13 µs of CPU per request against PrismWAF's 168 µs. Proxying
is cheap in both; the inspection is the cost. See
[Comparison with nginx alone](docs/nginx-comparison.md).

## Quick start

### Try the demo

With only Docker, start PrismWAF in front of a sample application:

```sh
docker compose -f examples/demo/compose.yaml up --build -d
```

Send a normal search, then a SQL injection:

```sh
curl "http://localhost:8080/search?q=shoes"
# GET /search?q=shoes HTTP/1.1  (the application's answer)

curl -i "http://localhost:8080/search?q=shoes'+OR+'1'='1"
# HTTP/1.1 403 Forbidden
# ...
# Reason: SQL injection in the query string, rule SQLI-001 (...)
```

Or run the whole tour shown above, with XSS, path traversal, command
injection, Log4Shell, a rate-limited login and the audit log:

```sh
./examples/demo/demo.sh
docker compose -f examples/demo/compose.yaml down   # when you are done
```

The demo names the matching rule in the 403 page so that you can see
what happened; PrismWAF does not do that by default.

To run PrismWAF from source instead, you need Go 1.25 or later.

### Reverse proxy (any language)

PrismWAF listens for clients and forwards clean requests to your
application, whatever it is written in:

```
client ─▶ PrismWAF :8080 ─▶ your application :8081
```

Start the example backend (an echo server on `:8081`); in practice, this
is your own application:

```sh
go run ./examples/backend
```

In another terminal, start PrismWAF in front of it:

```sh
go run ./cmd/prismwaf -listen :8080 -backend http://127.0.0.1:8081
```

Send a request through the proxy:

```sh
curl -i "http://127.0.0.1:8080/hello?name=prism"
```

Try an attack payload; PrismWAF blocks it before it reaches the backend:

```sh
curl -i "http://127.0.0.1:8080/items?id=1%20UNION%20SELECT%20password"
# HTTP/1.1 403 Forbidden
```

To add the OWASP Core Rule Set to the built-in signatures:

```sh
go run ./cmd/prismwaf -engine both -backend http://127.0.0.1:8081
```

With Docker:

```sh
docker build -t prismwaf .
docker run --rm -p 8080:8080 --add-host=host.docker.internal:host-gateway \
  -e PRISMWAF_BACKEND=http://host.docker.internal:8081 prismwaf
```

Make sure clients cannot reach the backend directly, e.g. by having it
listen on `127.0.0.1` only. Next: [Configuration](docs/configuration.md)
for all flags, [Deployment options](docs/deployment.md) for systemd,
containers and Kubernetes or Compose sidecars.

### Go middleware

Add the package to your Go module:

```sh
go get github.com/cmc-labo/prism-waf/prismwaf
```

Wrap your handler with `waf.Middleware`; the WAF then runs inside your
program, with no extra process:

```go
import "github.com/cmc-labo/prism-waf/prismwaf"

waf, err := prismwaf.New(prismwaf.Options{RateLimit: "300/1m"})
if err != nil {
	log.Fatal(err)
}
log.Fatal(http.ListenAndServe(":8080", waf.Middleware(mux)))
```

The middleware is a plain `func(http.Handler) http.Handler`, so it works
with `http.ServeMux`, chi, gorilla/mux, gin and echo. A complete program
is in [`examples/library`](examples/library/main.go):

```sh
go run ./examples/library
# in another terminal:
curl -i "http://127.0.0.1:8080/search?q=1'+OR+'1'='1"
# HTTP/1.1 403 Forbidden
```

Next: the [Go library guide](docs/library.md) for routers, rollout in
detection mode, recipes and testing.

## Documentation

- [Configuration](docs/configuration.md): all command-line flags
- [Deployment options](docs/deployment.md): reverse proxy, container
  image and sidecar (Kubernetes, Compose), Go library
- [Go library guide](docs/library.md): routers, geo filtering and bot
  protection, rollout, recipes, testing
- [Geo filtering and bot protection in the library](docs/library-geo-bot.md):
  step-by-step setup, handlers, rollout, troubleshooting
- [Headers for the backend](docs/internal-headers.md): `X-Prismwaf-*`
  headers and how they are protected
- [Signature detection](docs/detection.md)
- [OWASP Core Rule Set](docs/crs.md): engine selection, paranoia level,
  anomaly threshold, rule exclusions and use cases
- [Rate limiting](docs/rate-limiting.md)
- [Denial of service protection](docs/ddos.md): timeouts, connection and
  concurrency limits, bans
- [Bans](docs/bans.md): fail2ban-style jails, repeat offenders, the ban
  list file and the administration API
- [Business flow protection](docs/business-logic.md): failure and
  enumeration limits
- [Geo filtering](docs/geo-filtering.md)
- [API protection](docs/api-protection.md): OpenAPI validation, GraphQL
  limits, gRPC inspection
  and the [guide](docs/api-protection-guide.md): use cases, recommended
  configurations, troubleshooting
- [Bot protection](docs/bot-protection.md) and the
  [guide](docs/bot-protection-guide.md): rollout, tuning, search engines
- [Modes and audit log](docs/audit-log.md)
- [Load balancing](docs/load-balancing.md)
- [Caching](docs/caching.md)
- [HTTPS](docs/https.md)
- [Automatic certificates (ACME / Let's Encrypt)](docs/acme.md)
- [Performance](docs/performance.md): throughput, latency, CPU and memory
  by engine and traffic pattern, sizing
- [Security testing](docs/security-testing.md): detection and false
  positive rates by engine and attack type, fuzzing
- [Comparison with ModSecurity](docs/modsecurity-comparison.md):
  detection, throughput, latency and memory with the same CRS
- [Comparison with Coraza](docs/coraza-comparison.md): PrismWAF against
  Coraza's own middleware with the same CRS
- [Comparison with nginx alone](docs/nginx-comparison.md): what PrismWAF
  adds to a plain reverse proxy, and what it costs
- [Testing](docs/testing.md)
- [Development](docs/development.md)

## License

PrismWAF is released under the [MIT License](LICENSE).

Binaries also contain third-party code under their own licenses, notably
[OWASP Coraza](https://github.com/corazawaf/coraza) and the
[OWASP Core Rule Set](https://github.com/coreruleset/coreruleset)
(both Apache License 2.0).
[maxminddb-golang](https://github.com/oschwald/maxminddb-golang), which
reads GeoIP databases, is under the ISC License. GeoIP databases are not
included; see [Geo filtering](docs/geo-filtering.md#country-databases)
for their terms. API protection uses
[kin-openapi](https://github.com/getkin/kin-openapi) and
[gqlparser](https://github.com/vektah/gqlparser) (MIT License) and
[Protocol Buffers for Go](https://github.com/protocolbuffers/protobuf-go)
(BSD 3-Clause License).
