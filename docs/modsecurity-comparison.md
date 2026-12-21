# Comparison with ModSecurity

PrismWAF compared with ModSecurity v3, the most widely deployed open-source
WAF engine, on the same machine, the same traffic and the same attack corpus.
Measured on 2026-12-21.

- [Summary](#summary)
- [What was compared](#what-was-compared)
- [Detection](#detection)
- [Performance](#performance)
  - [Throughput and CPU time](#throughput-and-cpu-time)
  - [Large JSON bodies](#large-json-bodies)
  - [Latency](#latency)
  - [Memory](#memory)
- [Other differences](#other-differences)
- [Choosing](#choosing)
- [Limitations](#limitations)
- [Reproducing](#reproducing)

Raw results:

- Detection, with every missed payload and blocked legitimate value:
  [`benchmarks/modsecurity/detection.md`](benchmarks/modsecurity/detection.md)
- Performance, every measurement and run:
  [`results.md`](benchmarks/modsecurity/results.md) and
  [`results.json`](benchmarks/modsecurity/results.json)

## Summary

With the same OWASP Core Rule Set (CRS), on one ARM64 core:

| | PrismWAF, CRS PL1 | ModSecurity v3, CRS PL1 | PrismWAF, built-in signatures |
|---|---:|---:|---:|
| Attacks blocked (798 requests) | 92.7 % | 92.7 % | 84.5 % |
| Legitimate requests blocked (660) | 0.9 % | 0.9 % | 0.0 % |
| Mixed traffic, max throughput | 434 req/s | 182 req/s | 6,854 req/s |
| CPU per mixed request | 2.3 ms | 5.5 ms | 0.15 ms |
| CPU per page `GET` | 0.95 ms | 2.9 ms | 0.16 ms |
| One 64 KB JSON body (3,400 values) | 0.85 s | 1.14 s | 7.6 ms¹ |
| Peak memory, typical traffic | 59-67 MiB | 31-34 MiB | 27-30 MiB |
| Peak memory, 64 KB JSON bodies | 401 MiB | 92 MiB | 34 MiB |

¹ CPU time per request under load; the others are the time of one request
on an idle WAF.

- **Detection is identical.** With the same CRS, ModSecurity and PrismWAF
  block exactly the same requests, payload by payload: at paranoia level 1
  the same 26 missed payloads and the same 13 blocked legitimate values
  (6 requests outside developer content), and likewise at level 2. The rules decide, not the engine. The newest CRS (4.31) adds one
  XXE payload over CRS 4.25.
- **PrismWAF runs the CRS with 2 to 3 times less CPU**: 2.4 times the
  throughput with mixed traffic, 3.1 times with page views, 1.9 times with
  1 KB JSON bodies.
- **ModSecurity uses about half the memory**, and a quarter with large JSON
  bodies, where PrismWAF's CRS engine reached 401 MiB.
- **PrismWAF's built-in signatures** are 38 times faster than ModSecurity
  with the CRS, but miss more attacks (84.5 %). `-engine both` gets 97.7 %
  at about the cost of the CRS alone (see [Security testing](security-testing.md)).

## What was compared

| | PrismWAF | ModSecurity |
|---|---|---|
| Version | This repository, Go 1.25.0 | libmodsecurity 3 in nginx 1.30.9, image [`owasp/modsecurity-crs:4.25.2-nginx-202612200312-lts`](https://hub.docker.com/r/owasp/modsecurity-crs) |
| Rule engine | [Coraza](https://coraza.io) 3.8.1, a Go implementation of SecLang | libmodsecurity (C++) |
| Rules | OWASP CRS 4.25.0 | OWASP CRS 4.25.2 (same release line); 4.31.0 for detection only |
| Paranoia level, anomaly threshold | 1 or 2, 5 | 1 or 2, 5 |
| Response bodies | Not inspected (PrismWAF loads only the CRS request rules) | Not inspected (`MODSEC_RESP_BODY_ACCESS=off`) |
| Processes | One, `GOMAXPROCS=1` | nginx master and one worker (`NGINX_WORKER_PROCESSES=1`) |
| Maximum arguments | 4,000 (`-crs-max-args`) | 4,000 (`MODSEC_ARGUMENTS_LIMIT`) |
| Logs | Audit log of blocked requests, to a file | Access log, error log and audit log of relevant requests, to files in the container |

Everything else is the image's default configuration, with one change for
the performance measurements: the image proxies each request over a new
connection to the backend, so nginx was given a pool of idle connections
(`upstream` with `keepalive 64`), as PrismWAF has. Otherwise nginx would
pay for connection setup and PrismWAF would not.

The baselines are the same proxies without inspection: a minimal Go
reverse proxy (`go-proxy`) with PrismWAF's transport, and nginx from the same
image with ModSecurity's rule engine off (`nginx`).

## Detection

The [detection evaluation](security-testing.md#method) sent the same 798
attack requests (267 payloads, each in a query parameter, a form field and
a JSON field, Log4Shell also in a header, XXE in an XML body) and 741
legitimate requests to each WAF, ModSecurity over HTTP.

| Attack type | PrismWAF CRS PL1 | ModSecurity PL1 | ModSecurity CRS 4.31 PL1 | PrismWAF CRS PL2 | ModSecurity PL2 |
|---|---:|---:|---:|---:|---:|
| SQL injection | 95.2 % | 95.2 % | 95.2 % | 98.8 % | 98.8 % |
| XSS | 98.8 % | 98.8 % | 98.8 % | 98.8 % | 98.8 % |
| Path traversal | 94.1 % | 94.1 % | 94.1 % | 97.1 % | 97.1 % |
| Command injection | 76.9 % | 76.9 % | 76.9 % | 89.7 % | 89.7 % |
| Log4Shell | 100 % | 100 % | 100 % | 100 % | 100 % |
| XXE | 0 % | 0 % | 10 % | 0 % | 0 % |
| **All attacks** | **92.7 %** | **92.7 %** | **92.9 %** | **96.1 %** | **96.1 %** |
| **Legitimate requests blocked** (all but developer content) | **0.9 %** | **0.9 %** | **0.9 %** | **11.4 %** | **11.4 %** |

The lists of missed payloads and blocked legitimate values are identical
between PrismWAF and ModSecurity at both levels. ModSecurity's audit log
confirmed that it, not the backend, rejected the requests: 779 rejections at
level 1 and 905 at level 2, the numbers the evaluation counted.

So moving from ModSecurity to PrismWAF's CRS engine, or back, changes
neither what is detected nor what is wrongly blocked, and tuning carries
over: rule exclusions use the same SecLang directives. One difference
matters for exclusions on JSON: the engines name JSON arguments
differently, `json.items.0.name` in PrismWAF (Coraza) and
`json.items.array_0.name` in ModSecurity, so an exclusion that names array
elements must be adapted, e.g. `ARGS:/^json\.items\.(?:array_)?[0-9]+\.name$/`.

The CRS update from 4.25 to 4.31 detected one more payload, an XInclude
(`<xi:include href="file:///etc/passwd"/>`). Neither engine detects the
other XXE payloads with the CRS; PrismWAF's built-in signatures detect all
10.

## Performance

Measured with the [benchmark](performance.md#setup) of this repository:
the WAF on one CPU core (PrismWAF with `taskset`, ModSecurity's container
with `--cpuset-cpus`), the load generator and backend on the other, over
loopback, HTTP/1.1 with keep-alive. 3 runs of 10 seconds per measurement;
the tables give the median run. CPU time is that of the PrismWAF process,
or of all processes of the ModSecurity container (cgroup `cpu.stat`).

### Throughput and CPU time

Requests per second at saturation, 32 connections:

| Ruleset | Page `GET` | Search | JSON 1 KB | Login form | Attacks | Mixed |
|---|---:|---:|---:|---:|---:|---:|
| Go proxy, no inspection | 25,910 | 28,396 | 24,617 | 22,415 | 24,713 | 24,458 |
| nginx, no inspection | 20,199 | 18,975 | 20,508 | 19,669 | 22,836 | 19,023 |
| PrismWAF built-in | 6,204 | 7,967 | 3,962 | 5,887 | 15,436 | 6,854 |
| **PrismWAF CRS PL1** | **1,049** | **720** | **93** | **544** | **868** | **434** |
| **ModSecurity CRS PL1** | **341** | **225** | **48** | **233** | **381** | **182** |
| PrismWAF CRS PL2 | 535 | 357 | 44 | 279 | 468 | 260 |
| ModSecurity CRS PL2 | 231 | 149 | 33 | 155 | 249 | 128 |

CPU time per request in microseconds:

| Ruleset | Page `GET` | Search | JSON 1 KB | Login form | Attacks | Mixed |
|---|---:|---:|---:|---:|---:|---:|
| Go proxy, no inspection | 38 | 35 | 40 | 44 | 40 | 40 |
| nginx, no inspection | 49 | 52 | 48 | 50 | 43 | 51 |
| PrismWAF built-in | 159 | 125 | 252 | 168 | 62 | 145 |
| **PrismWAF CRS PL1** | **953** | **1,390** | **10,797** | **1,839** | **1,151** | **2,302** |
| **ModSecurity CRS PL1** | **2,927** | **4,434** | **20,633** | **4,284** | **2,625** | **5,479** |
| PrismWAF CRS PL2 | 1,872 | 2,795 | 22,708 | 3,578 | 2,134 | 3,838 |
| ModSecurity CRS PL2 | 4,316 | 6,692 | 30,675 | 6,447 | 4,042 | 7,822 |

The patterns are described in [Performance](performance.md#rulesets-and-traffic-patterns):
`Mixed` is 60 % page views, 25 % searches, 10 % JSON calls, 4 % logins and
1 % attacks.

- **Proxying alone** costs about the same: 40 µs per request in Go, 50 µs
  in nginx (which also writes an access log). The difference between the
  WAFs is the inspection.
- **The CRS costs 2.4 times as much CPU in ModSecurity** with mixed
  traffic at level 1 (5.5 ms against 2.3 ms), 3.1 times for a page view,
  and 1.9 times for a 1 KB JSON body. At level 2 the ratio is 1.4 to 2.4.
- **Both WAFs used their whole core** in every measurement above (0.97 to
  1.00), so these are the limits of one core.
- **Attacks**: nginx itself rejects the path traversal in the URL path
  (`/static/..%2F..%2F..%2Fetc%2Fpasswd`) with `400`, before ModSecurity
  runs, and ModSecurity rejects the other 5 attack kinds with `403`.
  PrismWAF rejects all 6 with `403`.
- Between the 3 runs, throughput varied by 11 % (median of max − min), up
  to 45 %; the differences between PrismWAF and ModSecurity, 1.9 to 3.2
  times, are well beyond that.

### Large JSON bodies

A 64 KB JSON order with 680 items (3,400 values) is the expensive case for
both, as the CRS runs its rules on every value. One request at a time, best
of 2-3:

| | Level 1 | Level 2 |
|---|---:|---:|
| PrismWAF CRS | 0.85 s | 1.6 s |
| ModSecurity CRS | 1.14 s | 1.9 s |
| PrismWAF built-in | 7.6 ms | |

(At level 2 rule 942200 blocked these requests, after evaluating every
value.) Under load with 32 connections, ModSecurity used 2.0 s of CPU per
request at level 1 against 0.79 s for PrismWAF, and at level 2 no request
completed within the 10-second measurement. Neither number is precise: a few
requests per run, and requests left over from the warm-up.

nginx without ModSecurity handled only 685 of these requests per second at
0.39 of a core: it was not CPU-bound, probably because nginx writes request
bodies over `client_body_buffer_size` (16 KB by default) to a temporary
file. This was not investigated further.

### Latency

At half of each WAF's own maximum throughput (fixed rate, latency measured
from when each request was due), p50 / p99 in milliseconds:

| Ruleset | Page `GET` | Search | JSON 1 KB | Mixed |
|---|---:|---:|---:|---:|
| PrismWAF CRS PL1 | 1.6 / 10.5 | 2.2 / 21.8 | 10.8 / 22.3 | 2.9 / 43.9 |
| ModSecurity CRS PL1 | 4.0 / 9.0 | 5.1 / 8.7 | 21.7 / 27.2 | 4.9 / 34.5 |
| PrismWAF CRS PL2 | 2.7 / 52.1 | 4.1 / 86.7 | 22.3 / 34.6 | 3.8 / 69.7 |
| ModSecurity CRS PL2 | 5.0 / 7.5 | 7.3 / 62.4 | 32.6 / 46.7 | 7.3 / 42.1 |

The median latency is about the CPU time per request, so ModSecurity's is
2 to 3 times PrismWAF's. The 99th percentiles are similar, and often lower
for ModSecurity, whose single nginx worker has no garbage collector or
scheduler; tail latencies varied a lot between runs on this shared VM. Note
that the rates differ: half of ModSecurity's maximum is a lower load than
half of PrismWAF's. The light load of the [Performance](performance.md#latency)
benchmark (200 requests per second) is more than half of ModSecurity's
maximum, so it was not measured for ModSecurity.

A difference in design that these numbers do not show: an nginx worker
runs ModSecurity's rules inside its event loop, so while it inspects one
request (more than a second for a large JSON body), the other connections of
that worker wait. Deployments run several workers for this reason. PrismWAF
inspects each request in its own goroutine, so a slow request takes one
core of `GOMAXPROCS`, and [`-crs-max-concurrent`](crs.md#-crs-max-concurrent)
limits how many run at once.

### Memory

Peak memory in MiB:

| Ruleset | Page `GET` | Mixed | JSON 1 KB | JSON 64 KB |
|---|---:|---:|---:|---:|
| Go proxy, no inspection | 14 | 15 | 15 | 15 |
| nginx, no inspection | 49 | 33 | 33 | 35 |
| PrismWAF built-in | 28 | 29 | 30 | 34 |
| PrismWAF CRS PL1 | 62 | 67 | 65 | 401 |
| ModSecurity CRS PL1 | 33 | 33 | 34 | 92 |
| PrismWAF CRS PL2 | 61 | 67 | 64 | 697 |
| ModSecurity CRS PL2 | 33 | 33 | 34 | 92 |

ModSecurity's container needs barely more memory than nginx alone, and
much less than PrismWAF's CRS engine: PrismWAF keeps the CRS rules and its
per-request state in Go's heap, and with large JSON bodies it inspected up
to 32 of them at once where the single nginx worker inspected one at a
time. Set [`-crs-max-concurrent`](crs.md#-crs-max-concurrent) to bound it.

The figures are measured differently: PrismWAF's is the process's peak
resident set (`VmHWM`), ModSecurity's the peak of its container's anonymous
and mapped-file memory (cgroup `memory.stat`, sampled every 100 ms, which
counts the pages that nginx's processes share once). They are comparable to
within a few MiB.

## Other differences

| | PrismWAF | ModSecurity v3 |
|---|---|---|
| Form | One static binary (reverse proxy), or `net/http` middleware in a Go program | A library (libmodsecurity) with connectors for web servers, mainly nginx; ModSecurity v2 is an Apache module |
| Rules | Built-in signatures, the CRS, or both; custom SecLang rules | The CRS and custom SecLang rules |
| Response inspection | No | Yes, with the CRS response rules (data leakage), at extra cost |
| Other protections | Rate limits, bans, bot protection, geo filtering, OpenAPI, GraphQL and gRPC validation, caching, ACME in the same binary | Through other nginx modules, CRS plugins or SecLang rules |
| Concurrency | Goroutines over all cores of `GOMAXPROCS` | One event loop per nginx worker; several workers |
| Configuration | Command-line flags or environment variables | nginx configuration and SecLang directives |

## Choosing

- **The same rules give the same protection.** If you use the CRS, the
  choice between the two does not change what is detected.
- **For CPU**, PrismWAF runs the CRS on 2 to 3 times fewer cores; with the
  built-in signatures or `-engine both`, the difference is larger or the
  detection higher.
- **For memory**, ModSecurity is smaller. With PrismWAF and the CRS, plan
  for about 70 MiB plus the bodies in progress, and limit them with
  `-crs-max-concurrent` and `-crs-max-args`.
- **If you already run nginx**, ModSecurity fits in it, and inspects
  responses if you need that. If you run Go services or want one binary
  with rate limits and bot protection, PrismWAF fits better.

## Limitations

- **One core, one small VM.** A 2-vCPU ARM64 VM with 1.9 GiB of memory,
  shared with other containers. The ratios matter more than the absolute
  numbers. On x86-64, or with libmodsecurity built differently (e.g. PCRE
  with or without JIT), the ratio may differ.
- **One ModSecurity build**, the official OWASP image as distributed, with
  the changes listed in [What was compared](#what-was-compared). It was not
  tuned beyond that, nor was PrismWAF.
- **ModSecurity ran in a container**, with host networking, and PrismWAF
  as a plain process. A container adds little CPU cost, but the comparison
  is not between two bare processes.
- **The CRS releases differ slightly**: 4.25.0 in PrismWAF and 4.25.2 in
  ModSecurity. The detection results were identical regardless.
- **Synthetic traffic and our own corpus.** See the limitations of
  [Performance](performance.md#limitations) and
  [Security testing](security-testing.md#limitations).

## Reproducing

Detection, with Docker:

```sh
docker compose -f evaluation/modsecurity/compose.yaml up --build -d --wait
PRISMWAF_EVAL_TARGETS="modsecurity PL1=http://127.0.0.1:8091,modsecurity PL2=http://127.0.0.1:8092,modsecurity CRS 4.31 PL1=http://127.0.0.1:8093" \
  PRISMWAF_EVAL_REPORT=$PWD/docs/benchmarks/modsecurity/detection.md \
  go test -run TestReport -count=1 ./evaluation/
docker compose -f evaluation/modsecurity/compose.yaml down
```

`PRISMWAF_EVAL_TARGETS` takes any WAF as `name=URL`, as long as it
forwards clean requests to an application that answers `200`.

Performance, with Docker on Linux, about 80 minutes:

```sh
go run ./bench -rulesets go-proxy,builtin,crs-pl1,crs-pl2,nginx,modsec-pl1,modsec-pl2 \
  -out docs/benchmarks/modsecurity
```

The `nginx`, `modsec-pl1` and `modsec-pl2` rulesets run the ModSecurity
image on the CPUs of `-waf-cpus`; they run only when named. The headings of
the generated `results.md` say "PrismWAF" for the WAF under test, whichever
it is.
