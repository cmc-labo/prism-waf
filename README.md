# PrismWAF

PrismWAF is a reverse-proxy Web Application Firewall written in Go.

## Features

- **Attack detection**: built-in signatures for SQL injection, XSS, path
  traversal, OS command injection, Log4Shell and XXE, with normalization
  that defeats encoding tricks ([details](docs/detection.md))
- **OWASP Core Rule Set v4**: optionally run the CRS through the
  [Coraza](https://coraza.io/) engine, embedded in the binary
  ([details](docs/crs.md))
- **Structured bodies**: JSON and XML bodies are parsed and every value is
  inspected on its own
- **Rate limiting**: limit requests per client, overall and per path, e.g.
  5 login attempts per minute, and alert through a webhook or a command
  when the limits are triggered too often ([details](docs/rate-limiting.md))
- **Denial of service protection**: time out slow clients (Slowloris,
  slow POST), limit connections and requests in progress per client and
  in total, shed load with `503`, and ban clients that keep getting
  rejected ([details](docs/ddos.md))
- **fail2ban-style bans**: jails that count rejections by reason (e.g. 5
  attacks in 10 minutes ban for an hour), longer bans for repeat
  offenders, a ban list kept across restarts, and an API to list, add and
  remove bans ([details](docs/bans.md))
- **Business flow protection**: stop password, code and coupon guessing by
  limiting failed attempts per client, and ID enumeration (scraping,
  broken object level authorization) by limiting distinct IDs per client
  ([details](docs/business-logic.md))
- **API protection**: validate REST requests against the API's OpenAPI
  3.0/3.1 document; limit the depth, fields, aliases and batches of
  GraphQL queries and block introspection; inspect gRPC and gRPC-Web calls
  message by message while they stream, with optional protobuf schema
  validation; alert when rejected API requests surge
  ([details](docs/api-protection.md))
- **Geo filtering**: allow or block countries with a GeoIP database
  (MaxMind GeoLite2, DB-IP, IPinfo), and pass the client's country to the
  backend ([details](docs/geo-filtering.md))
- **Bot protection**: score how likely each request comes from a bot and
  make HTTP libraries, crawlers and scrapers solve a proof-of-work
  challenge that browsers pass automatically, or a CAPTCHA (Turnstile,
  hCaptcha, reCAPTCHA); allow or block categories such as AI crawlers,
  let DNS-verified search engines through, and alert when challenges or
  blocks surge ([details](docs/bot-protection.md))
- **Detection mode and audit log**: log instead of block while tuning;
  JSON Lines events with the matched rule and payload
  ([details](docs/audit-log.md))
- **Load balancing**: several backends, round-robin or least-connections,
  failover and health checks ([details](docs/load-balancing.md))
- **Caching**: keep cacheable backend responses in memory and serve them
  like a CDN node, after the WAF has checked each request; `304`
  responses, one backend request for concurrent misses, revalidation,
  stale responses while refreshing or when the backend is down, gzip
  compression, purging ([details](docs/caching.md))
- **HTTPS**: TLS termination, HTTP/2, SNI, HSTS, mutual TLS, HTTPS
  backends ([details](docs/https.md)), and automatic certificates from
  Let's Encrypt or any ACME CA, with expiry notifications by webhook or
  command ([details](docs/acme.md))
- **Flexible deployment**: a reverse proxy, a container image for running
  as a sidecar (configuration by environment variables, liveness and
  readiness probes, Kubernetes and Compose examples), or a Go library
  that adds PrismWAF to an application as `net/http` middleware, with
  geo filtering, bot protection and the `X-Prismwaf-*` headers
  ([details](docs/deployment.md), [library guide](docs/library.md))

## Quick start

Requirements: Go 1.25 or later.

Start the example backend (an echo server on `:8081`):

```sh
go run ./examples/backend
```

In another terminal, start PrismWAF in front of it:

```sh
go run ./cmd/prismwaf -listen :8080 -backend http://127.0.0.1:8081
```

Send a request through the proxy:

```sh
curl -i http://127.0.0.1:8080/hello?name=prism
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

With Docker, or inside a Go program:

```sh
docker build -t prismwaf .
docker run --rm -p 8080:8080 --add-host=host.docker.internal:host-gateway \
  -e PRISMWAF_BACKEND=http://host.docker.internal:8081 prismwaf
```

```go
waf, err := prismwaf.New(prismwaf.Options{RateLimit: "300/1m"}) // github.com/cmc-labo/prism-waf/prismwaf
http.ListenAndServe(":8080", waf.Middleware(mux))
```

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
