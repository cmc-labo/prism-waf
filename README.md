# PrismWAF

PrismWAF is a reverse-proxy Web Application Firewall written in Go.

## Features

### Attack detection

- **Built-in signatures**: SQL injection, XSS, path traversal, command
  injection, Log4Shell and XXE, with decoding that defeats encoding tricks
  ([details](docs/detection.md))
- **OWASP Core Rule Set v4**: run through the embedded
  [Coraza](https://coraza.io/) engine, instead of or alongside the
  signatures ([details](docs/crs.md))
- **API protection**: OpenAPI validation, GraphQL limits, gRPC message
  inspection; JSON and XML values are inspected one by one
  ([details](docs/api-protection.md))

### Abuse and traffic control

- **Rate limiting**: per client, overall and per path
  ([details](docs/rate-limiting.md))
- **Denial of service protection**: slow-client timeouts, connection and
  concurrency limits, load shedding ([details](docs/ddos.md))
- **Bans**: fail2ban-style jails, repeat offenders, a ban list kept across
  restarts and an admin API ([details](docs/bans.md))
- **Business flow protection**: limits on failed logins, code guessing and
  ID enumeration ([details](docs/business-logic.md))
- **Bot protection**: bot scoring, proof-of-work or CAPTCHA challenges,
  verified search engines ([details](docs/bot-protection.md))
- **Geo filtering**: allow or block countries with a GeoIP database
  ([details](docs/geo-filtering.md))

### Operations

- **Detection mode and audit log**: log instead of block while tuning;
  JSON Lines events ([details](docs/audit-log.md))
- **Load balancing**: round-robin or least-connections, health checks
  ([details](docs/load-balancing.md))
- **Caching**: serve cacheable responses from memory like a CDN node
  ([details](docs/caching.md))
- **HTTPS**: TLS termination, HTTP/2, mutual TLS
  ([details](docs/https.md)) and Let's Encrypt certificates
  ([details](docs/acme.md))
- **Deployment**: reverse proxy, container or sidecar, or Go `net/http`
  middleware ([details](docs/deployment.md),
  [library guide](docs/library.md))

Alerts by webhook or command are available for rate limits, API
rejections, bot challenges and certificate expiry.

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
