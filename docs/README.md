# PrismWAF documentation

| Guide | Contents |
|-------|----------|
| [Configuration](configuration.md) | Every command-line flag, grouped by topic, with deployment examples |
| [Deployment options](deployment.md) | Reverse proxy, container image, environment variables, probes and shutdown, sidecar in Kubernetes and Docker Compose, the Go library |
| [Go library guide](library.md) | Embedding PrismWAF in a Go program: quick start, routers (chi, gorilla/mux, gin, echo), geo filtering and bot protection with the `X-Prismwaf-*` headers, rollout in detection mode, recipes, testing, production checklist |
| [Geo filtering and bot protection in the library](library-geo-bot.md) | Step-by-step setup in Go: the database and key, the smallest setup, using the country and bot score in handlers, rollout, configurations for common cases, testing, troubleshooting, option reference |
| [Headers for the backend](internal-headers.md) | The `X-Prismwaf-*` headers (country, bot score), when they are set, how forged or dropped headers are prevented, using them safely in the backend |
| [Signature detection](detection.md) | The built-in signatures, normalization of encoded payloads, JSON and XML bodies, the body size limit |
| [OWASP Core Rule Set](crs.md) | `-engine`, paranoia level, anomaly threshold, rule exclusions, tested use cases, performance |
| [Rate limiting](rate-limiting.md) | Limits per client and per path, bursts, IPv6, proxies, exemptions, tuning in detection mode, alerts |
| [Denial of service protection](ddos.md) | Slow clients, connection limits, requests in progress and load shedding, bans, network-level attacks, measurements |
| [Bans](bans.md) | fail2ban-style bans: jails per rejection reason, longer bans for repeat offenders, a ban list kept across restarts, an administration API, recommended jails, troubleshooting |
| [Business flow protection](business-logic.md) | Failure limits against password, code and coupon guessing, enumeration limits against ID harvesting, rollout in detection mode |
| [Geo filtering](geo-filtering.md) | Allowing or blocking countries, GeoIP databases and their updates, the country header for the backend, rollout in detection mode |
| [API protection](api-protection.md) | OpenAPI validation of REST requests, GraphQL limits, introspection and schema validation, gRPC and gRPC-Web inspection while streaming, responses and audit events, rollout, alerts |
| [API protection guide](api-protection-guide.md) | Which protection for which API, recommended configurations for REST, GraphQL and gRPC use cases, making OpenAPI documents strict, choosing GraphQL limits, persisted queries, rollout, troubleshooting tables with real error messages, checklist |
| [Bot protection](bot-protection.md) | Bot score, categories, verified search engines, proof-of-work and CAPTCHA challenges, clearance cookies, rollout in detection mode, alerts |
| [Bot protection guide](bot-protection-guide.md) | Planning and rollout, configurations for common sites, tuning thresholds, troubleshooting false positives, search engines and SEO |
| [Modes and audit log](audit-log.md) | Block and detection mode, the audit event format, client IP behind proxies |
| [Load balancing](load-balancing.md) | Several backends, balancing policies, failover, health checks |
| [Caching](caching.md) | Caching backend responses in memory like a CDN node: what is cached, credentials, `X-Cache`, `304`, expired responses (revalidation, stale-while-revalidate, stale-if-error), gzip compression, purging, order with the protections |
| [HTTPS](https.md) | TLS termination, SNI, HSTS, mutual TLS, HTTPS backends |
| [Automatic certificates](acme.md) | ACME/Let's Encrypt: requirements, rate limits, staging, expiry notifications, systemd, troubleshooting |
| [Performance](performance.md) | Throughput, latency, CPU time and memory per request with each engine and protection, for page views, searches, JSON APIs, forms and attacks; sizing, tuning, how to reproduce the benchmark |
| [Security testing](security-testing.md) | Detection and false positive rates of each engine by attack type and kind of input, what each engine misses, fuzzing of the parsers and decoders, findings and fixes; the full tables in [Detection results](detection-results.md) |
| [Comparison with ModSecurity](modsecurity-comparison.md) | ModSecurity v3 (nginx) and PrismWAF with the same OWASP CRS, measured on the same machine: detection and false positives payload by payload, throughput, CPU time, latency and memory; other differences; how to reproduce |
| [Comparison with Coraza](coraza-comparison.md) | PrismWAF against Coraza's own `net/http` middleware with the same CRS: detection, the argument limit, concurrency and memory, CPU time; how to reproduce |
| [Comparison with nginx alone](nginx-comparison.md) | PrismWAF against nginx without a WAF module: detection, malformed requests, CPU, TLS, latency and memory, features, using both; how to reproduce |
| [Testing](testing.md) | Unit and end-to-end tests of bot protection, the CRS, ACME expiry notifications (with a fake ACME CA), geo filtering, API protection, business flow protection and denial of service protection, browser and live tests, test results |
| [Development](development.md) | Tests, benchmarks, building, project layout |
