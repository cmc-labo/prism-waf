# PrismWAF benchmark results

2026-12-22T22:23:23Z, linux/arm64, 2 CPUs (model not reported), 1967 MiB, kernel 5.15.0-89-generic, go1.25.0. PrismWAF on CPUs "1", load generator and backend on "0". Median of 3 runs. PrismWAF is started afresh for each pattern; "crashed" means that it ended during the measurement, e.g. killed by the kernel for lack of memory.

## Throughput (requests/s)

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 20141 | 22404 | 19959 | 12964 | 20607 | 21718 | 21351 | 17020 |
| builtin | 7432 | 8147 | 4067 | 139 | 6438 | 17181 | 5907 | 5798 |
| full | 5901 | 6945 | 3356 | 103 | 5275 | 12595 | 5462 | 5403 |
| nginx-alone | 66088 | 69741 | 59395 | 27560 | 58476 | 46969 | 62710 | 24024 |
| nginx-alone-log | 59735 | | | | | | 58083 | |
| nginx-alone-limits | 61138 | | | | | | 61951 | |
| nginx-alone-tls | 58714 | | | | | | | 2499 |
| builtin-tls | 6681 | | | | | | | 2501 |

## PrismWAF CPU time per request (µs)

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 49 | 43 | 49 | 77 | 47 | 46 | 46 | 57 |
| builtin | 134 | 122 | 245 | 7195 | 155 | 57 | 168 | 170 |
| full | 168 | 144 | 296 | 9712 | 189 | 78 | 182 | 183 |
| nginx-alone | 12 | 12 | 14 | 28 | 14 | 15 | 13 | 26 |
| nginx-alone-log | 15 | | | | | | 15 | |
| nginx-alone-limits | 13 | | | | | | 14 | |
| nginx-alone-tls | 16 | | | | | | | 357 |
| builtin-tls | 149 | | | | | | | 397 |

## PrismWAF CPU use at max throughput (cores)

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 0.99 | 0.97 | 0.98 | 0.99 | 0.98 | 1.00 | 0.98 | 0.97 |
| builtin | 1.00 | 0.99 | 0.99 | 1.00 | 1.00 | 0.97 | 0.99 | 0.98 |
| full | 0.99 | 1.00 | 0.99 | 1.00 | 1.00 | 0.98 | 0.99 | 0.99 |
| nginx-alone | 0.81 | 0.82 | 0.83 | 0.78 | 0.81 | 0.72 | 0.81 | 0.61 |
| nginx-alone-log | 0.89 | | | | | | 0.88 | |
| nginx-alone-limits | 0.81 | | | | | | 0.84 | |
| nginx-alone-tls | 0.93 | | | | | | | 0.89 |
| builtin-tls | 0.99 | | | | | | | 0.99 |

## Latency at max throughput, p50 / p99 (ms)

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 1.51 / 4.00 | 1.36 / 3.56 | 1.54 / 3.81 | 2.37 / 5.24 | 1.51 / 3.26 | 1.44 / 3.19 | 1.44 / 3.43 | 1.85 / 3.90 |
| builtin | 3.85 / 8.33 | 3.40 / 8.24 | 7.46 / 14.75 | 236.93 / 355.82 | 4.40 / 9.45 | 1.71 / 6.21 | 4.61 / 16.96 | 5.28 / 15.37 |
| full | 4.84 / 11.55 | 4.10 / 8.96 | 9.26 / 19.00 | 315.88 / 558.42 | 5.48 / 12.27 | 2.32 / 9.10 | 5.13 / 13.57 | 5.74 / 14.34 |
| nginx-alone | 0.40 / 1.20 | 0.39 / 1.04 | 0.43 / 1.71 | 0.93 / 3.69 | 0.44 / 1.64 | 0.53 / 2.72 | 0.42 / 1.41 | 1.22 / 3.14 |
| nginx-alone-log | 0.42 / 1.72 | | | | | | 0.43 / 1.75 | |
| nginx-alone-limits | 0.41 / 1.61 | | | | | | 0.42 / 1.50 | |
| nginx-alone-tls | 0.45 / 1.54 | | | | | | | 11.66 / 35.37 |
| builtin-tls | 4.31 / 10.78 | | | | | | | 12.12 / 25.57 |

## Latency at light load, p50 / p99 / p99.9 (ms)

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 1.55 / 11.36 / 16.41 | 1.45 / 7.49 / 14.85 | 1.56 / 4.12 / 9.35 | 1.68 / 8.37 / 14.73 | | | 1.41 / 13.44 / 25.43 | |
| builtin | 2.15 / 15.83 / 41.59 | 2.27 / 10.20 / 20.90 | 2.82 / 12.44 / 27.56 | | | | 2.19 / 12.36 / 24.71 | |
| full | 2.23 / 14.99 / 23.29 | 2.46 / 14.42 / 39.40 | 2.99 / 10.44 / 19.72 | | | | 2.23 / 18.45 / 39.83 | |
| nginx-alone | 1.22 / 4.92 / 15.63 | 1.39 / 4.52 / 17.85 | 1.34 / 9.32 / 19.82 | 1.36 / 7.09 / 44.51 | | | 1.27 / 10.21 / 23.02 | |
| nginx-alone-log | 1.38 / 8.93 / 14.69 | | | | | | 1.28 / 9.93 / 15.87 | |
| nginx-alone-limits | 1.30 / 11.60 / 21.06 | | | | | | 1.34 / 4.56 / 11.79 | |
| nginx-alone-tls | 1.38 / 6.63 / 16.01 | | | | | | | |
| builtin-tls | 2.35 / 18.63 / 39.62 | | | | | | | |

## Latency at half of max throughput, p50 / p99 / p99.9 (ms)

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 0.27 / 73.47 / 113.20 | 0.25 / 6.76 / 21.83 | 0.36 / 27.38 / 35.42 | 0.66 / 38.34 / 49.52 | | | 0.30 / 5.22 / 21.77 | |
| builtin | 0.89 / 77.37 / 110.90 | 0.29 / 28.89 / 47.72 | 1.13 / 39.68 / 69.99 | 9.61 / 159.48 / 245.28 | | | 0.88 / 15.44 / 42.41 | |
| full | 1.08 / 37.54 / 53.99 | 0.94 / 15.17 / 34.74 | 1.28 / 83.00 / 104.25 | 11.33 / 44.67 / 76.38 | | | 1.12 / 129.17 / 154.01 | |
| nginx-alone | 0.20 / 33.84 / 42.60 | 0.19 / 8.76 / 18.43 | 0.19 / 115.23 / 138.02 | 0.22 / 118.54 / 149.56 | | | 0.20 / 21.29 / 33.21 | |
| nginx-alone-log | 0.20 / 170.50 / 191.73 | | | | | | 0.21 / 129.17 / 140.38 | |
| nginx-alone-limits | 0.20 / 57.88 / 80.14 | | | | | | 0.28 / 58.57 / 66.13 | |
| nginx-alone-tls | 0.21 / 41.40 / 64.52 | | | | | | | |
| builtin-tls | 0.87 / 10.65 / 40.54 | | | | | | | |

## Peak memory of PrismWAF (MiB)

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 21 | 21 | 19 | 22 | 18 | 18 | 21 | 19 |
| builtin | 29 | 29 | 29 | 34 | 27 | 26 | 28 | 27 |
| full | 30 | 30 | 29 | 38 | 28 | 27 | 31 | 29 |
| nginx-alone | 8 | 4 | 4 | 8 | 4 | 4 | 5 | 4 |
| nginx-alone-log | 6 | | | | | | 4 | |
| nginx-alone-limits | 13 | | | | | | 4 | |
| nginx-alone-tls | 9 | | | | | | | 5 |
| builtin-tls | 31 | | | | | | | 28 |

## Errors and statuses at max throughput

| Ruleset | get | search | json-1k | json-64k | form | attack | mixed | get-newconn |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go-proxy | 200: 201434 | 200: 224064 | 200: 199616 | 200: 129660 | 200: 206087 | 200: 217195 | 200: 213534 | 200: 170227 |
| builtin | 200: 74336 | 200: 81485 | 200: 40690 | 200: 1412 | 200: 64389 | 200: 28193, 403: 143641 | 200: 58641, 403: 443 | 200: 57996 |
| full | 200: 59030 | 200: 69469 | 200: 33582 | 200: 1042 | 200: 52765 | 200: 20669, 403: 105309 | 200: 54230, 403: 410 | 200: 54049 |
| nginx-alone | 200: 660892 | 200: 697431 | 200: 593969 | 200: 275612 | 200: 584777 | 200: 390813, 400: 78892 | 200: 623981, 400: 3137 | 200: 240252 |
| nginx-alone-log | 200: 597360 | | | | | | 200: 578165, 400: 2906 | |
| nginx-alone-limits | 200: 611401 | | | | | | 200: 616429, 400: 3102 | |
| nginx-alone-tls | 200: 587155 | | | | | | | 200: 25004 |
| builtin-tls | 200: 66840 | | | | | | | 200: 25033 |

