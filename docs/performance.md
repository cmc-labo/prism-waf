# Performance

How much throughput and latency PrismWAF costs with each engine and
protection, for different kinds of traffic, measured on 2026-12-12 with the
benchmark in [`bench/`](../bench). The raw results of every run are in
[`benchmarks/2026-12-12/`](benchmarks/2026-12-12).

- [Summary](#summary)
- [Setup](#setup)
- [Rulesets and traffic patterns](#rulesets-and-traffic-patterns)
- [Results](#results)
  - [Throughput](#throughput)
  - [CPU time per request](#cpu-time-per-request)
  - [Latency](#latency)
  - [Memory](#memory)
  - [Responses](#responses)
- [Findings](#findings)
- [Sizing](#sizing)
- [Tuning](#tuning)
- [Running the benchmark](#running-the-benchmark)
- [Limitations](#limitations)

## Summary

On one ARM core, a 2-vCPU VM:

| Ruleset | Mixed traffic | Page `GET` | JSON 1 KB | JSON 64 KB | CPU per mixed request | Memory |
|---------|-----:|-----:|-----:|-----:|-----:|-----:|
| Go reverse proxy, no inspection | 27,900 req/s | 28,300 req/s | 23,300 req/s | 16,700 req/s | 0.035 ms | 14 MiB |
| Built-in signatures (default) | 6,700 req/s | 7,500 req/s | 4,100 req/s | 134 req/s | 0.15 ms | 28 MiB |
| Built-in, every protection on | 6,000 req/s | 6,600 req/s | 3,400 req/s | 108 req/s | 0.16 ms | 31 MiB |
| OWASP CRS, paranoia level 1 | 470 req/s | 1,080 req/s | 93 req/s | 1 req/s | 2.1 ms | 67 MiB |
| OWASP CRS, paranoia level 2 | 270 req/s | 600 req/s | 51 req/s | 0.6 req/s | 3.7 ms | 66 MiB |

- **The built-in signatures** handle about 6,700 requests per second per
  core with typical traffic, at 0.15 ms of CPU per request, of which 0.035 ms
  is the proxying itself. Turning on every other protection (rate limits,
  bans, failure limits, bot protection, geo filtering, OpenAPI validation)
  adds about 10 %.
- **The CRS** costs 7 to 100 times as much CPU as the built-in signatures,
  mostly in proportion to the number of arguments: about 0.9 ms per request
  plus 0.23 ms per argument at paranoia level 1, twice that at level 2. A
  JSON body with 3,400 values takes 0.8 s at level 1 and 1.7 s at level 2.
- **Latency** at a light load: 2.4 ms median with the built-in signatures,
  3.3 ms with the CRS, against 1.5 ms through a plain Go proxy and 1.0 ms
  direct, on loopback.
- **Large JSON bodies** are the expensive case for both engines: 7.5 ms per
  64 KB body with the built-in signatures.
- **TLS** costs nothing noticeable on reused connections, and 0.24 ms of CPU
  per new connection (full TLS 1.3 handshake with ECDSA P-256).

The benchmark found three problems, two of them fixed:

- PrismWAF kept only 2 idle connections to the backend; with concurrent
  requests most opened a new connection. Fixed: throughput +48 %.
- The CRS kept tens of kilobytes per argument for every request in progress,
  without a limit; 32 connections with 64 KB JSON bodies drove PrismWAF past
  1 GB until the kernel killed it. Fixed with
  [`-crs-max-concurrent`](crs.md#-crs-max-concurrent).
- The built-in signatures do not detect the SQL injection `admin'--` in a
  login form; the CRS does. Not fixed yet.

See [Findings](#findings).

## Setup

| | |
|---|---|
| Machine | VM with 2 ARM64 vCPUs (model not reported by the hypervisor), 1.9 GiB of memory, Linux 5.15 |
| PrismWAF | Built from this repository with Go 1.25.0, pinned to CPU 1 with `taskset`, `GOMAXPROCS=1` |
| Load generator and backend | One process pinned to CPU 0, over loopback |
| Backend | Go `net/http` server: a 2 KB HTML page, or 300 bytes of JSON under `/api/` |
| Protocol | HTTP/1.1, keep-alive unless stated; HTTPS only for `builtin-tls` |
| Runs | 3 runs of every measurement; the tables show the median run (by throughput, or by p99 latency at fixed rates) |

PrismWAF is started afresh for each ruleset and pattern, and warmed up for
2 seconds. Then each pattern is measured three ways, for 10 seconds each:

- **Max throughput**: 32 connections send requests back to back (closed
  loop). PrismWAF's single core is saturated, so latency includes queueing.
- **Light load**: 200 requests per second at fixed intervals (open loop),
  when that is less than half of the max throughput.
- **Half load**: half of the max throughput at fixed intervals.

At fixed rates, latency is measured from when a request was due, not from
when a connection was free to send it, so a stall counts against every
request it delays (no coordinated omission).

PrismWAF's CPU time comes from `/proc/<pid>/stat`, and its peak memory from
`VmHWM` (peak resident set size). CPU time per request is the most portable
figure: it scales with CPU speed, and on several cores the throughput is
roughly cores ÷ CPU time per request.

The load generator is a minimal HTTP/1.1 client written for the benchmark,
so that it costs much less than what it measures. The `direct` ruleset, which
sends to the backend without PrismWAF, shows its limit: 70,000-76,000
requests per second.

## Rulesets and traffic patterns

| Ruleset | What runs |
|---------|-----------|
| `direct` | No PrismWAF: the load generator sends straight to the backend |
| `go-proxy` | A minimal Go reverse proxy (`net/http/httputil`) without inspection, on PrismWAF's CPU: the cost of proxying alone |
| `builtin` | PrismWAF with its defaults: the built-in signatures |
| `crs-pl1` | `-engine crs -crs-max-args 4000` |
| `crs-pl2` | `-engine crs -crs-paranoia-level 2 -crs-max-args 4000`, with rule 942200 excluded for item names (see [Findings](#crs-paranoia-level-2-false-positive)) |
| `both` | `-engine both -crs-max-args 4000` |
| `full` | Built-in signatures with every other protection: `-trusted-proxies`, `-rate-limit`, `-ban` with a jail, `-failure-limit`, `-max-client-requests`, `-bot-protection`, `-geo-db` with `-geo-block KP`, `-openapi`. The limits are set high enough not to reject the benchmark's traffic, so this measures their cost, not their effect |
| `builtin-tls` | Built-in signatures over HTTPS (TLS 1.3, ECDSA P-256 certificate) |

The benchmark can also run nginx with ModSecurity v3 and the same CRS in
Docker (rulesets `nginx`, `modsec-pl1` and `modsec-pl2`), which it runs only
when named: see [Comparison with ModSecurity](modsecurity-comparison.md).
Likewise `coraza-pl1` and `coraza-pl2` run Coraza's own middleware with the
CRS: see [Comparison with Coraza](coraza-comparison.md). The `nginx-alone`
rulesets run nginx from the official image without any WAF module: see
[Comparison with nginx alone](nginx-comparison.md).

`-crs-max-args 4000` lets the 64 KB JSON body (3,400 values) through: with
the default of 1000 it gets `400` (rule 9500001).

| Pattern | Requests |
|---------|----------|
| `get` | `GET` of pages and static files with Chrome's headers and cookies (~800 bytes) |
| `search` | `GET /api/search` with 5 query parameters |
| `json-1k` | `POST /api/orders` with a 1 KB JSON body (9 items, 45 values) |
| `json-64k` | `POST /api/orders` with a 64 KB JSON body (680 items, 3,400 values) |
| `form` | `POST /login` with a URL-encoded form |
| `attack` | SQL injection, XSS, path traversal and command injection in 6 kinds of requests |
| `mixed` | 60 % `get`, 25 % `search`, 10 % `json-1k`, 4 % `form`, 1 % `attack` |
| `get-newconn` | Like `get`, but a new connection for each request |

Each pattern cycles through 256 variants (paths, parameters, cookies), with
clients from two countries in `X-Forwarded-For`. The requests are valid for
the OpenAPI document of the `full` ruleset.

## Results

Medians of 3 runs. The full tables, with p90, p99.9 and the maximum, are
in [`results.md`](benchmarks/2026-12-12/results.md), and every run is in
[`results.json`](benchmarks/2026-12-12/results.json).

### Throughput

Requests per second at saturation, PrismWAF on one core:

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| direct | 76,189 | 75,859 | 72,838 | 36,040 | 68,126 | 73,312 | 76,204 | 22,499 |
| go-proxy | 28,280 | 24,745 | 23,347 | 16,651 | 24,890 | 26,629 | 27,945 | 21,499 |
| builtin | 7,483 | 7,673 | 4,118 | 134 | 6,331 | 17,749 | 6,743 | 6,768 |
| full | 6,589 | 7,170 | 3,434 | 108 | 5,810 | 14,903 | 6,045 | 6,112 |
| builtin-tls | 7,429 | | | | | | | 2,566 |
| crs-pl1 | 1,078 | 700 | 93 | 1.3 | 555 | 842 | 473 | 999 |
| crs-pl2 | 605 | 401 | 51 | 0.6 | 316 | 438 | 267 | 568 |
| both | 966 | 655 | 91 | 1.3 | 552 | 3,585 | 449 | 896 |

PrismWAF used 0.97-1.00 of its core in every measurement, so these are
the limits of one core. The `json-64k` throughput of the CRS rulesets is from
45 or fewer requests per run, and therefore rough.

### CPU time per request

Microseconds of PrismWAF CPU time per request at saturation:

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 34 | 40 | 42 | 59 | 40 | 37 | 35 | 46 |
| builtin | 131 | 130 | 242 | 7,450 | 156 | 56 | 148 | 147 |
| full | 151 | 139 | 290 | 9,276 | 171 | 67 | 164 | 162 |
| builtin-tls | 134 | | | | | | | 387 |
| crs-pl1 | 927 | 1,429 | 10,780 | 786,444 | 1,799 | 1,187 | 2,112 | 996 |
| crs-pl2 | 1,651 | 2,493 | 19,776 | 1,708,571 | 3,164 | 2,278 | 3,734 | 1,762 |
| both | 1,035 | 1,528 | 10,997 | 748,222 | 1,813 | 279 | 2,228 | 1,115 |

How to read it:

- **Inspection alone** is the difference from `go-proxy`: about 0.1 ms for
  a `GET` with Chrome's headers and cookies with the built-in signatures,
  and 0.2 ms for 1 KB of JSON.
- **The other protections** (`full` − `builtin`) add 10-20 µs per request,
  and 30-50 µs per KB of JSON, which the OpenAPI validation parses again.
- **Rejected attacks are cheap** with the built-in signatures (56 µs): the
  request stops at the first match and is not forwarded. With `both`, the
  built-in signatures reject 5 of the 6 attack kinds before the CRS runs,
  so `attack` costs 279 µs instead of 1,187 µs. The CRS evaluates every rule
  before deciding, so an attack costs about as much as a clean request.
- **A new connection** costs 16 µs more without TLS, and 240 µs more with
  TLS (a full handshake each time, without session resumption).

### Latency

At a light load (200 requests per second), p50 / p99 / p99.9 in
milliseconds:

| Ruleset | get | search | json-1k | mixed |
|---|---:|---:|---:|---:|
| direct | 0.98 / 6.02 / 11.30 | 1.07 / 2.42 / 9.87 | 1.00 / 3.30 / 6.33 | 1.14 / 2.55 / 8.82 |
| go-proxy | 1.48 / 8.80 / 18.26 | 1.58 / 8.52 / 14.76 | 1.43 / 3.51 / 16.54 | 1.65 / 3.00 / 6.62 |
| builtin | 2.42 / 5.07 / 11.34 | 1.95 / 8.06 / 13.39 | 2.52 / 11.85 / 31.07 | 2.42 / 7.78 / 23.63 |
| full | 2.42 / 8.40 / 18.10 | 2.53 / 6.40 / 13.88 | 3.06 / 10.48 / 16.45 | 2.54 / 8.41 / 14.81 |
| builtin-tls | 2.52 / 9.29 / 14.66 | | | |
| crs-pl1 | 3.35 / 17.53 / 19.77 | 3.22 / 20.43 / 26.87 | — | 2.23 / 48.52 / 90.74 |
| crs-pl2 | 3.36 / 20.66 / 25.08 | 3.48 / 160.53 / 198.86 | — | — |
| both | 3.29 / 18.03 / 26.02 | 3.15 / 19.40 / 22.87 | — | 2.41 / 36.31 / 66.92 |

"—": 200 requests per second is more than half of what the ruleset can
handle on one core, so it was not measured as a light load.

At half of the max throughput (open loop), p50 / p99 in milliseconds:

| Ruleset | get | json-1k | json-64k | mixed |
|---|---:|---:|---:|---:|
| builtin | 0.75 / 78.16 | 1.15 / 33.73 | 8.98 / 151.21 | 0.90 / 9.91 |
| full | 0.89 / 13.24 | 1.17 / 5.50 | 10.74 / 14.15 | 0.91 / 7.80 |
| crs-pl1 | 1.60 / 9.48 | 10.83 / 20.64 | 890 / 1,064 | 2.16 / 30.37 |
| crs-pl2 | 2.37 / 39.97 | 20.03 / 34.31 | 1,561 / 1,561 | 3.51 / 45.50 |

At max throughput (32 connections on a saturated core), p50 / p99 in
milliseconds:

| Ruleset | get | json-1k | json-64k | mixed |
|---|---:|---:|---:|---:|
| go-proxy | 1.03 / 2.29 | 1.31 / 2.89 | 1.76 / 3.66 | 1.06 / 2.14 |
| builtin | 3.73 / 8.79 | 7.38 / 14.30 | 240 / 478 | 4.21 / 9.56 |
| full | 4.30 / 9.35 | 8.90 / 16.42 | 295 / 544 | 4.74 / 10.30 |
| crs-pl1 | 27.26 / 52.17 | 343 / 568 | 17,101 / 25,160 | 65.63 / 128.38 |
| crs-pl2 | 52.35 / 88.45 | 633 / 674 | 20,423 / 29,215 | 120.60 / 191.13 |

What the latency figures show:

- **The median** is what PrismWAF adds: about 1 ms over a plain Go proxy
  with the built-in signatures, 2 ms with the CRS, at a light load. It is
  more than the CPU time because an idle process takes time to wake up on
  this VM; on loopback with a fast backend, `direct` already shows 1 ms.
- **The tail** (p99, p99.9) is dominated by the VM: the load generator and
  the backend share a CPU, and other processes ran on the machine. Even
  `direct` has a p99 of up to 6 ms at a light load and over 100 ms at half
  load in some runs. Compare rows, and treat single tail values as noise.
- **At saturation** a request waits for those ahead of it: the median is
  about the CPU time per request × the 32 connections. With the CRS and
  64 KB bodies, that is 17-20 seconds; some requests reached the load
  generator's 30-second timeout (the 15 errors of `crs-pl2`).

### Memory

Peak resident memory of PrismWAF in MiB, for each pattern at max throughput
with 32 connections:

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 13 | 14 | 15 | 15 | 13 | 13 | 14 | 13 |
| builtin | 28 | 29 | 29 | 34 | 27 | 26 | 28 | 27 |
| full | 29 | 30 | 32 | 36 | 28 | 28 | 31 | 28 |
| builtin-tls | 30 | | | | | | | 28 |
| crs-pl1 | 60 | 61 | 65 | 386 | 59 | 58 | 67 | 61 |
| crs-pl2 | 61 | 61 | 65 | 685 | 59 | 58 | 66 | 61 |
| both | 61 | 62 | 65 | 413 | 60 | 59 | 67 | 61 |

The built-in signatures need about 30 MiB, the CRS about 60 MiB, plus what
the requests in progress hold. Coraza keeps tens of kilobytes per argument
until a request has been inspected, so a 64 KB JSON body with 3,400 values
takes 170 MB or more at once; [`-crs-max-concurrent`](crs.md#-crs-max-concurrent)
bounds how many requests do so at the same time (one per CPU by default).

### Responses

Every request of the clean patterns got `200`, with no errors, except the
`crs-pl2` timeouts above. The `mixed` pattern's 1 % of attacks got `403`.
For `attack`:

| Ruleset | Blocked | Passed |
|---|---:|---:|
| builtin, full | 83.6 % | 16.4 % |
| crs-pl1, crs-pl2, both | 100 % | 0 % |

The requests that passed the built-in signatures are the login form with
`username=admin'--` ([below](#sql-comment-injection-not-detected-by-the-built-in-signatures)).

## Findings

### Connections to the backend were not reused (fixed)

PrismWAF used Go's default HTTP transport, which keeps only 2 idle
connections per backend. With more concurrent requests than that, most
responses closed their connection, and the next request opened a new one:
after a few seconds of load there were 8,178 sockets in `TIME_WAIT`. On a
remote backend under sustained load, that risks exhausting the local ports,
and every request pays for a new TCP connection.

PrismWAF now keeps up to 256 idle connections per backend (`TIME_WAIT`: 33).
With the built-in signatures on one core, the `get` throughput rose from
4,318 to 6,379 requests per second (+48 %) and the CPU time per request fell
from 198 to 152 µs, in a pilot run before the measurements above. This
applies to the binary and to [load balancing](load-balancing.md); the
[Go library](library.md) does not proxy.

### The CRS could exhaust the memory (fixed)

The CRS inspected every request in progress at the same time. With 32
connections sending 64 KB JSON bodies, PrismWAF grew past 1.1 GB on this
1.9 GiB machine, and the kernel killed it 10 times in one benchmark run (and
other processes on the machine with it). Measured in the `crs` package:

| Arguments | Body | CPU time | Allocated per request |
|---:|---:|---:|---:|
| 50 | 0.9 KB | 14 ms | 3.7 MB |
| 500 | 9 KB | 100 ms | 28 MB |
| 1,000 | 18 KB | 230 ms | 40 MB |
| 3,400 | 63 KB | 1,000 ms | 172 MB |

Even with the default `-crs-max-args 1000`, 32 concurrent requests with
1000 arguments each could need over 1 GB.

Inspection is CPU-bound, so inspecting more requests at once than there
are CPUs does not finish them sooner. PrismWAF now inspects at most one
request per CPU with the CRS ([`-crs-max-concurrent`](crs.md#-crs-max-concurrent));
the others wait. With the same load, the peak memory is now 386 MiB at
paranoia level 1 and 685 MiB at level 2, and PrismWAF was not killed once in
the measurements above, while the CRS throughput of the other patterns was
the same as before the change within the variation between runs (e.g.
`get` 1,088 before, 1,078 after; `json-1k` 84 before, 93 after).

### Large JSON bodies are expensive

With the built-in signatures, a 64 KB JSON body with 3,400 values costs
7.5 ms of CPU, 30 times as much as a 1 KB body for 60 times the size: per
value, about 2 µs. A profile shows two thirds of the time in matching each
value: several normalizations, SQL comment stripping and regular
expressions, with about 98,000 allocations per request. This can be
optimized; until then, keep [`-max-body`](detection.md) as low as your
application allows.

With the CRS, the cost is 0.23 ms per value at paranoia level 1, so a body
with thousands of values takes most of a second. Keep
[`-crs-max-args`](crs.md#-crs-max-args) low, or use the built-in engine for
APIs with large arrays.

### CRS paranoia level 2 false positive

At paranoia level 2, rule 942200 (MySQL comment or space-obfuscated
injection) blocked the product name `Trail running shoes, size 22` in the
JSON patterns. A deployment at level 2 needs exclusions for such fields; the
benchmark uses

```
SecRuleUpdateTargetById 942200 "!ARGS:/^json\.items\.[0-9]+\.name$/"
```

with `-crs-rules-after` ([rule exclusions](crs.md#-crs-rules-before-and--crs-rules-after)).

### SQL comment injection not detected by the built-in signatures

The built-in signatures let `username=admin'--&password=x` pass: a quote
followed by an SQL comment, which turns a login query into one that
ignores the password. The CRS detects it (rule 942100, libinjection).
Use `-engine both` where SQL injection in login forms matters, until the
built-in signatures cover it.

### CPU time grows with the number of arguments with the CRS

The CRS's CPU time per request is about 0.9 ms plus 0.23 ms per argument at
paranoia level 1 (`get` 0.93 ms, `search` with 5 parameters 1.4 ms,
`json-1k` with 45 values 10.8 ms, `json-64k` with 3,400 values 786 ms), and
about twice that at level 2. This agrees with the 0.25 ms per argument
measured by the [end-to-end tests](testing.md#results-1).

## Sizing

CPU cores needed ≈ peak requests per second × CPU time per request ÷ the
utilization you allow (e.g. 0.6). From the `mixed` pattern on this machine:

| Ruleset | CPU per request | Cores for 1,000 req/s | Cores for 10,000 req/s |
|---|---:|---:|---:|
| Built-in signatures | 0.15 ms | 0.25 | 2.5 |
| Every protection on | 0.16 ms | 0.27 | 2.7 |
| CRS, paranoia level 1 | 2.1 ms | 3.5 | 35 |
| Built-in and CRS | 2.2 ms | 3.7 | 37 |
| CRS, paranoia level 2 | 3.7 ms | 6.2 | 62 |

(at 60 % utilization)

Your traffic will differ: measure the CPU time per request of PrismWAF in
production (process CPU time ÷ requests), or run the benchmark on your
hardware. Server CPUs may be faster per core than this VM. Plan for the
largest requests too: one JSON body with 3,400 values takes 7.5 ms with the
built-in signatures and 0.8 s with the CRS.

Memory: 30 MiB for the built-in signatures; for the CRS, 60 MiB plus
`-crs-max-concurrent` × the largest allowed request (`-crs-max-args` × about
40 KB), plus Go's garbage collector headroom.

## Tuning

- **Choose the engine for the traffic.** The built-in signatures cost about
  a tenth of the CRS. The CRS detects more (see [above](#sql-comment-injection-not-detected-by-the-built-in-signatures)).
  `-engine both` costs about as much as the CRS for clean requests and
  rejects most attacks at the built-in signatures' cost.
- **Lower `-max-body` and `-crs-max-args`** to what the application needs:
  inspection cost grows with the body and the number of arguments.
- **Rate limit per client** ([`-rate-limit`](rate-limiting.md)) so that a
  few clients cannot use large requests to take all the CPU; it costs a few
  microseconds per request.
- **Keep connections open** between clients and PrismWAF: with TLS, a new
  connection costs about twice as much CPU as the request itself.
- **Give PrismWAF one core per ~6,000 requests per second** of typical
  traffic with the built-in signatures, or per ~500 with the CRS, as a
  starting point, and measure.

## Running the benchmark

```sh
go run ./bench                                    # everything, about 75 minutes
go run ./bench -list                              # rulesets and patterns
go run ./bench -rulesets builtin,crs-pl1 -patterns get,mixed -runs 1
go run ./bench -prismwaf ./bin/prismwaf -out /tmp/results
```

It needs Linux (CPU pinning with `taskset`, `/proc`) and at least 2 CPUs.
It builds PrismWAF unless `-prismwaf` is given, and writes `results.json`
and `results.md` to `-out` (default `bench-results/`) after each ruleset.

| Flag | Default | Description |
|------|---------|-------------|
| `-rulesets`, `-patterns` | all | Comma-separated names to run; the rulesets of ModSecurity, Coraza and nginx only when named |
| `-runs` | `3` | Runs of each measurement; the report shows the median |
| `-duration`, `-warmup` | `10s`, `2s` | Length of each measurement and of the warmup |
| `-conns` | `32` | Connections at max throughput |
| `-rate-conns` | `64` | Connections available at fixed rates |
| `-light-rate` | `200` | Light load in requests per second; `0` to skip |
| `-half-load` | `true` | Also measure at half of the max throughput |
| `-waf-cpus`, `-bench-cpus` | `1`, `0` | CPUs for PrismWAF and for the load generator and backend |
| `-waf-memory-max` | none | Memory limit of the WAF process without swap, e.g. `800M`, in a systemd user scope |

On a machine with more CPUs, give PrismWAF several with `-waf-cpus 2-3`
(`GOMAXPROCS` follows), and give the load generator enough CPUs that the
`direct` throughput stays well above PrismWAF's.

## Limitations

- **One core.** PrismWAF ran with `GOMAXPROCS=1`. Throughput on several
  cores should scale with them, as requests are independent, but this was not
  measured.
- **One small VM, shared.** The load generator and the backend shared a
  CPU, and other processes ran on the machine with memory under pressure.
  Between the 3 runs, the throughput of a measurement varied by 9 % (median
  of max − min), up to 28 %; tail latencies varied much more. Differences
  of less than about 20 % between rulesets are not significant.
- **Loopback and a trivial backend.** Real networks and backends add their
  own latency; PrismWAF's share of it is the CPU time above.
- **HTTP/1.1 only.** HTTP/2, gRPC and WebSocket traffic were not measured.
- **Synthetic traffic.** The patterns are typical requests, not a
  recording of a real site. In particular, the rate limits and bot
  protection were measured with clients that never trip them.
- **Caching was off.** With [caching](caching.md), cached responses skip
  the backend but are still inspected.
