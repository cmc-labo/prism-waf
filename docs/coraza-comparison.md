# Comparison with Coraza

PrismWAF runs the OWASP Core Rule Set (CRS) with
[Coraza](https://coraza.io), so the question here is not which engine is
better, but what PrismWAF adds or costs compared with using Coraza directly:
Coraza's own `net/http` middleware with the CRS, set up as the Coraza
documentation shows. Measured on 2026-12-22 on the same machine, traffic
and attack corpus as the [comparison with ModSecurity](modsecurity-comparison.md).

- [Summary](#summary)
- [What was compared](#what-was-compared)
- [Detection](#detection)
- [Differences in handling requests](#differences-in-handling-requests)
- [Performance](#performance)
- [Choosing](#choosing)
- [Limitations](#limitations)
- [Reproducing](#reproducing)

Raw results:
[`benchmarks/coraza/detection.md`](benchmarks/coraza/detection.md),
[`results.md`](benchmarks/coraza/results.md) and
[`results.json`](benchmarks/coraza/results.json).

## Summary

| | PrismWAF, CRS PL1 | Coraza middleware, CRS PL1 |
|---|---:|---:|
| Attacks blocked (798 requests) | 92.7 % | 92.7 % |
| Legitimate requests blocked (660) | 0.9 % | 0.9 % |
| Attack after 1,000 dummy arguments | Rejected (`400`) | **Passes** (`200`) |
| CPU per mixed request | 2.5 ms | 2.1 ms |
| Mixed traffic, max throughput | 407 req/s | 472 req/s |
| Peak memory, page views, searches, forms | 58-62 MiB | 68-82 MiB |
| Peak memory, mixed traffic, 32 connections | 67 MiB | 206 MiB |
| Peak memory, 1 KB JSON bodies, 32 connections | 66 MiB | 221 MiB |
| 64 KB JSON bodies, 32 connections | 399 MiB | **Killed at 800 MiB** |

- **Detection is identical**, payload by payload, at paranoia levels 1 and 2.
- **CPU time is the same** within the variation between runs: PrismWAF's
  own work around Coraza does not cost measurable CPU.
- **PrismWAF closes a gap in Coraza's argument handling.** Coraza does not
  inspect arguments beyond its limit (1,000 by default), so an SQL injection
  placed after 1,000 dummy form fields passes its middleware. PrismWAF
  rejects such requests.
- **PrismWAF bounds the memory.** Coraza's middleware inspects every
  request in progress at once, and keeps tens of kilobytes per argument for
  each. 32 connections sending 64 KB JSON bodies drove it past 800 MiB in
  each of the 3 runs, where the kernel killed it. PrismWAF inspects at most
  `-crs-max-concurrent` requests at a time (by default one per core), and
  peaked at 399 MiB.

## What was compared

| | PrismWAF | Coraza middleware |
|---|---|---|
| Code | This repository, `-engine crs` | [`internal/plaincoraza`](../internal/plaincoraza/plaincoraza.go): `coraza/v3/http.WrapHandler` in front of the same Go reverse proxy as the `go-proxy` baseline |
| Coraza, CRS | 3.8.1, CRS 4.25.0 | Same modules, same versions |
| Configuration | Built by PrismWAF (see [OWASP Core Rule Set](crs.md)) | `@coraza.conf-recommended`, `@crs-setup.conf.example`, `@owasp_crs/*.conf`, as in the coraza-coreruleset README, with `SecRuleEngine On` |
| Response bodies | Not inspected | Not inspected: `SecResponseBodyAccess Off` (the recommended configuration turns it on) |
| Paranoia level, threshold | 1 or 2, 5 | 1 or 2, 5 |
| Maximum arguments | 1,000 for detection; 4,000 for performance (`-crs-max-args`) | 1,000 (default) for detection; 4,000 for performance (`SecArgumentsLimit`) |
| Audit log | Blocked requests, to a file | Coraza's audit log of relevant requests, to a file, for performance |

Coraza's middleware was given the same settings as PrismWAF where they
matter for the comparison, so that the differences are PrismWAF's own.

## Detection

The [detection evaluation](security-testing.md#method) sent the same 798
attack requests and 741 legitimate requests to both, over HTTP:

| Attack type | PrismWAF PL1 | Coraza PL1 | PrismWAF PL2 | Coraza PL2 |
|---|---:|---:|---:|---:|
| SQL injection | 95.2 % | 95.2 % | 98.8 % | 98.8 % |
| XSS | 98.8 % | 98.8 % | 98.8 % | 98.8 % |
| Path traversal | 94.1 % | 94.1 % | 97.1 % | 97.1 % |
| Command injection | 76.9 % | 76.9 % | 89.7 % | 89.7 % |
| Log4Shell | 100 % | 100 % | 100 % | 100 % |
| XXE | 0 % | 0 % | 0 % | 0 % |
| **All attacks** | **92.7 %** | **92.7 %** | **96.1 %** | **96.1 %** |
| **Legitimate requests blocked** (all but developer content) | **0.9 %** | **0.9 %** | **11.4 %** | **11.4 %** |

The lists of missed payloads and blocked legitimate values are the same.
ModSecurity gave the same results too: with the same CRS, the three
engines agree on every request of this corpus. To detect more,
PrismWAF's `-engine both` adds the built-in signatures to the CRS
(97.7 %, see [Security testing](security-testing.md)).

## Differences in handling requests

These come from how each feeds requests to Coraza, not from the rules. Each
was checked with a request, and the first is a test,
[`internal/plaincoraza/plaincoraza_test.go`](../internal/plaincoraza/plaincoraza_test.go).

| | PrismWAF | Coraza middleware |
|---|---|---|
| More arguments than the limit | Rejected with `400` (rule 9500001) before the rules run | The arguments beyond the limit are not inspected: an attack after 1,000 dummy arguments passes |
| Requests inspected at once | At most `-crs-max-concurrent` (default: one per core); the others wait | All requests in progress |
| Body size | Bodies over `-max-body` (default 128 KiB) are rejected before inspection | Up to 13 MB (`SecRequestBodyLimit`); bodies over 128 KB are written to temporary files |
| `Content-Length` of requests built in code | Added from `Request.ContentLength` if the header is missing | Not added: CRS rule 920180 counts against a request built with `httptest.NewRequest` that has a body |
| Rules loaded | The CRS request rules | All CRS rules, including the response rules |
| Built-in signatures | `-engine both` | No |

The argument limit is a detection gap: with Coraza's middleware as
documented, this request passes, with the payload as the 1,001st
argument:

```sh
body="$(printf 'f=x&%.0s' $(seq 1000))comment=1%27%20UNION%20SELECT%20password%20FROM%20users--"
curl -s -o /dev/null -w '%{http_code}\n' -d "$body" http://localhost:8080/comments
# Coraza middleware: 200 (forwarded); PrismWAF: 400
```

Raising `SecArgumentsLimit` only moves the limit. PrismWAF keeps one more
argument than allowed and rejects the request when it is reached, so that
nothing goes uninspected. Set the limit with `-crs-max-args`.

The `Content-Length` difference does not matter for real traffic, in which
clients send the header; it matters when testing handlers with requests
built in code, where Coraza's middleware blocks more than it would in
production (this is why the detection evaluation sent its requests to
Coraza over HTTP).

## Performance

Measured with the [benchmark](performance.md#setup) of this repository, on
one ARM64 core, with a memory limit of 800 MiB without swap for each WAF
(`-waf-memory-max 800M`), so that a WAF that runs out of memory is killed
instead of disturbing the machine. Both run the same Go reverse proxy. 3
runs of 10 seconds; the tables give the median run.

Requests per second at saturation, 32 connections:

| Ruleset | Page `GET` | Search | JSON 1 KB | JSON 64 KB | Login form | Attacks | Mixed |
|---|---:|---:|---:|---:|---:|---:|---:|
| Go proxy, no inspection | 22,334 | 23,116 | 21,511 | 14,336 | 21,473 | 23,202 | 23,382 |
| **PrismWAF CRS PL1** | **1,041** | **639** | **92** | **1.3** | **593** | **852** | **407** |
| **Coraza CRS PL1** | **1,016** | **688** | **84** | **killed** | **541** | **857** | **472** |
| PrismWAF CRS PL2 | 622 | 407 | 51 | 0.5 | 311 | 500 | 273 |
| Coraza CRS PL2 | 523 | 370 | 44 | killed | 303 | 438 | 234 |

CPU time per request in microseconds:

| Ruleset | Page `GET` | Search | JSON 1 KB | Login form | Attacks | Mixed |
|---|---:|---:|---:|---:|---:|---:|
| Go proxy, no inspection | 43 | 43 | 46 | 46 | 43 | 42 |
| PrismWAF CRS PL1 | 960 | 1,564 | 10,751 | 1,687 | 1,175 | 2,453 |
| Coraza CRS PL1 | 984 | 1,454 | 11,896 | 1,850 | 1,167 | 2,122 |
| PrismWAF CRS PL2 | 1,607 | 2,453 | 19,467 | 3,211 | 2,000 | 3,667 |
| Coraza CRS PL2 | 1,910 | 2,698 | 22,882 | 3,302 | 2,281 | 4,265 |

The differences go both ways and are no larger than the variation of one
WAF between runs (12 % median, up to 30 %). The only consistent one was for
page views on new connections at level 1: 1,232 µs for Coraza against
954 µs for PrismWAF in all 3 runs, which was not investigated.

Peak memory in MiB:

| Ruleset | Page `GET` | Mixed | JSON 1 KB | JSON 64 KB |
|---|---:|---:|---:|---:|
| Go proxy, no inspection | 21 | 21 | 22 | 22 |
| PrismWAF CRS PL1 | 62 | 67 | 66 | 399 |
| Coraza CRS PL1 | 77 | 206 | 221 | killed at 800 |
| PrismWAF CRS PL2 | 61 | 68 | 65 | 701 |
| Coraza CRS PL2 | 83 | 192 | 242 | killed at 800 |

With 32 connections, Coraza's middleware inspected up to 32 requests at
once, each holding its arguments until the end of its inspection; PrismWAF
inspected one at a time on its one core and queued the others, at the same
throughput. With 64 KB bodies (3,400 values each), Coraza went over the
800 MiB limit during the measurement, in every run at both levels.

Latency at half of the maximum throughput was the same at the median
(e.g. 1.8 ms against 1.7 ms for page views at level 1) and varied too much
at the 99th percentile on this shared VM to compare; see
[`results.md`](benchmarks/coraza/results.md).

## Choosing

- **In a Go program that already uses Coraza**, PrismWAF's
  [Go middleware](library.md) gives the same detection at the same CPU cost,
  with bounded memory, no argument-limit gap, and the built-in signatures
  and other protections available.
- **If you keep Coraza's middleware**, add what PrismWAF does: reject
  requests with more arguments than `SecArgumentsLimit` (a rule on `&ARGS`
  with the limit one higher than allowed), limit the requests inspected at
  once, and limit the body size.
- **For other servers**, Coraza is also available for Caddy and as a
  proxy-wasm filter for Envoy; those were not measured here.

## Limitations

- **One core, one small VM**, as in [Performance](performance.md#limitations):
  differences under about 20 % are not significant.
- **Coraza's `net/http` middleware only.** Coraza for Caddy, Envoy (proxy-wasm)
  and other connectors feed requests differently, and may handle the
  argument limit, concurrency and memory differently.
- **The memory limit decided the 64 KB result.** Without it, Coraza's
  middleware would have used more memory rather than being killed; how much
  depends on the number of connections.
- **Our own corpus and synthetic traffic.** See
  [Security testing](security-testing.md#limitations).

## Reproducing

Detection, without Docker:

```sh
PRISMWAF_EVAL_CORAZA=1 PRISMWAF_EVAL_REPORT=$PWD/docs/benchmarks/coraza/detection.md \
  go test -run TestReport -count=1 ./evaluation/
go test ./internal/plaincoraza/    # the argument limit
```

Performance, on Linux with systemd (for `-waf-memory-max`), about 55 minutes:

```sh
go run ./bench -rulesets go-proxy,crs-pl1,crs-pl2,coraza-pl1,coraza-pl2 \
  -waf-memory-max 800M -out docs/benchmarks/coraza
```

The `coraza-pl1` and `coraza-pl2` rulesets run only when named.
