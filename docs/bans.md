# Bans (fail2ban style)

PrismWAF can ban clients that keep getting rejected, like
[fail2ban](https://github.com/fail2ban/fail2ban) bans the addresses that
keep failing in log files. It does not read logs: it counts its own
rejections, the moment it makes them, and the ban takes effect on the next
request.

A banned client gets `403` with `Connection: close` for every request, and
when it is the TCP peer, its new connections are closed as soon as they
are accepted, before TLS. A client that sends a flood of attacks then
costs about as much as a firewall rule.

```sh
prismwaf -backend http://127.0.0.1:3000 \
  -rate-limit 300/1m \
  -ban 300/1m \
  -ban-jail "attacks:signature,crs,api=5/10m for 1h" \
  -ban-jail "logins:failure_limit=3/1h for 6h" \
  -ban-max-duration 168h \
  -ban-state /var/lib/prismwaf/bans.json \
  -ban-admin-listen 127.0.0.1:9092
```

This configuration does the following:

- **The jail of `-ban`:** a client with 300 rejections a minute, for any
  reason, is banned for 10 minutes (`-ban-duration`).
- **`attacks`:** a client with 5 blocked attacks in 10 minutes is banned
  for 1 hour. Attacks are signatures, CRS rules and API protection.
- **`logins`:** a client that reaches a [failure
  limit](business-logic.md) 3 times in an hour is banned for 6 hours.
- **Repeat offenders:** each further ban of a client is twice as long as
  its last one, up to a week.
- **Restarts:** the bans are kept across restarts.
- **The administration listener:** on the loopback address, it lists the
  bans, adds bans by hand and removes them.

- [fail2ban and PrismWAF](#fail2ban-and-prismwaf)
- [Options](#options)
- [Jails](#jails)
- [Recommended jails](#recommended-jails)
- [Repeat offenders](#repeat-offenders)
- [The ban list file](#the-ban-list-file)
- [The administration API](#the-administration-api)
- [Audit events and logs](#audit-events-and-logs)
- [Rolling out](#rolling-out)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)

## fail2ban and PrismWAF

| fail2ban | PrismWAF |
|----------|----------|
| Jail | `-ban-jail NAME:...`; the jail of `-ban` is named `default` |
| Filter (`failregex`) | The jail's reasons, e.g. `signature,crs`: the [audit event reasons](audit-log.md) of the rejections it counts |
| `maxretry` / `findtime` | `N/WINDOW`, e.g. `5/10m` |
| `bantime` | `for DURATION`, or `-ban-duration` |
| `bantime.increment`, `bantime.maxtime` | `-ban-max-duration`: doubling, up to this |
| `ignoreip` | `-rate-limit-exempt` |
| Action (e.g. iptables) | Built in: `403` with `Connection: close`, and new connections closed when they are accepted |
| `dbfile` | `-ban-state` |
| `fail2ban-client status` / `banip` / `unbanip` | `GET /bans`, `POST /bans`, `DELETE /bans` on `-ban-admin-listen` |

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `-ban` | (none) | The `default` jail: ban clients whose requests are rejected `N` times per `WINDOW`, for any reason, e.g. `300/1m` |
| `-ban-jail` | (none) | A jail, as `NAME[:REASON,...]=N/WINDOW[ for DURATION]`, e.g. `attacks:signature,crs=5/10m for 1h`; repeatable |
| `-ban-duration` | `10m` | How long the jail of `-ban`, and jails without `for DURATION`, ban |
| `-ban-max-duration` | `0` (off) | Ban repeat offenders for longer: each ban of a client is twice its previous one, up to this, e.g. `168h` |
| `-ban-state` | (none) | File to keep the ban list in across restarts; saved every 10 seconds if it changed, and at shutdown |
| `-ban-admin-listen` | (none) | Address of a separate listener to list, add and remove bans, e.g. `127.0.0.1:9092` |
| `-rate-limit-exempt` | (none) | Clients that are never banned, e.g. your offices and monitoring |
| `-rate-limit-max-clients` | `100000` | Maximum number of clients tracked at once by each jail, and of bans |

`-ban-duration`, `-ban-max-duration`, `-ban-state` and `-ban-admin-listen`
require `-ban` or at least one `-ban-jail`. Like every flag, they can be
set with [environment variables](deployment.md#configuration-with-environment-variables), e.g.
`PRISMWAF_BAN_JAIL`; give one jail per line.

## Jails

A jail counts the rejections of each client for its reasons. When a client
goes over the jail's rate, the jail bans it. The ban applies to all of the
client's requests, not only to those of that kind.

```
NAME[:REASON,...]=N/WINDOW[ for DURATION]
```

- **`NAME`:** up to 32 lowercase letters, digits, `-` and `_`. `default`
  is the jail of `-ban`, and `manual` holds the bans added by hand.
- **`REASON`:** what counts, from the reasons below. Without reasons,
  every rejection counts, like `-ban`.
- **`N/WINDOW`:** a rate, like the [rate limits](rate-limiting.md).
  `5/10m` allows a burst of 5 rejections and refills one every 2 minutes,
  so 5 attacks in a row ban, and so does an attack every minute for 10
  minutes.
- **`DURATION`:** a Go duration, e.g. `30m`, `6h`, `168h`. Without it,
  `-ban-duration` is used. The longest allowed is 10 years.

| Reason | Rejection |
|--------|-----------|
| `signature` | Built-in signatures: SQL injection, XSS, path traversal, … |
| `crs` | An [OWASP CRS](crs.md) rule |
| `api` | [API protection](api-protection.md): OpenAPI, GraphQL, gRPC |
| `bot` | [Bot protection](bot-protection.md) blocked the client: a blocked category, a score over `-bot-block-score`, or a gRPC client that would have been challenged. Challenge pages do not count |
| `geo` | A [country](geo-filtering.md) that is not allowed |
| `rate_limit` | A [rate limit](rate-limiting.md) |
| `failure_limit`, `enumeration` | A [failure or enumeration limit](business-logic.md) |
| `concurrency` | `-max-client-requests` |
| `body_too_large`, `unsupported_encoding`, `invalid_encoding` | The body could not be inspected |
| `slow_request` | The body was sent too slowly |

### How rejections are counted

- **Only rejections count.** In detection mode, nobody is banned, not even
  for the bodies that are too slow, which are rejected in both modes.
  Responses of `500` and above are errors of PrismWAF,
  not of the client, and do not count.
- **gRPC counts too.** A rejected call counts whether its method, its
  metadata or one of its messages was rejected.
- **Every matching jail counts.** An attack counts in `attacks` and in the
  `default` jail of `-ban`. If several jails go over at once, the one that
  bans longest wins.
- **A ban starts the count over.** The client's counts in all jails are
  reset, as fail2ban does. Without that, a ban shorter than its window
  would end with the client one rejection away from the next ban.
- **Nothing counts during a ban.** Rejections of requests that were in
  progress when the ban started are ignored.
- **The client is the same as for the rate limits.** That is the IP
  address, or the `/64` network for IPv6. Behind
  [`-trusted-proxies`](audit-log.md#client-ip), it is the client in
  `X-Forwarded-For`; its requests are rejected, but the proxy's
  connections are not closed.

## Recommended jails

| Jail | Bans | Why |
|------|------|-----|
| `attacks:signature,crs,api=5/10m for 1h` | Scanners and attack tools | Real users almost never trigger 5 signatures in 10 minutes. Check the [false positives](crs.md) of your site first |
| `logins:failure_limit=3/1h for 6h` | Password and code guessing that goes on after the failure limit | The [failure limit](business-logic.md) already rejects the guesses; the ban stops the rest of the client's traffic too |
| `bots:bot=30/1m for 1h` | Blocked bots that keep coming back | Blocks of AI crawlers or bad bots that ignore `403` |
| `scrapers:enumeration=5/1h for 24h` | ID enumeration | |
| `-ban 300/1m` (the `default` jail) | Floods over the rate limits | A catch-all: well above what a real user gets rejected, e.g. the rate limit itself |
| `noise:body_too_large,invalid_encoding,unsupported_encoding=10/10m` | Broken or malicious clients | |

Ban for longer when the rejections are certain to be malicious (attacks),
and for shorter when a real user can cause them (rate limits behind a
shared NAT, mobile networks, corporate proxies). For networks with many
users behind one address, such as your offices, use
`-rate-limit-exempt`.

`geo` rejects every request of a client anyway, so a `geo` jail only
closes connections earlier. `concurrency` and `rate_limit` reject floods
whose requests cost little; ban them with the `default` jail, at a high
rate.

## Repeat offenders

With `-ban-max-duration`, a client that is banned again is banned for
twice as long as last time, up to `-ban-max-duration`. This is fail2ban's
`bantime.increment` with `bantime.factor = 1` and `bantime.maxtime`. With
`-ban-jail "attacks:signature=5/10m for 1h" -ban-max-duration 168h`:

| Ban | Duration |
|-----|----------|
| 1st | 1 hour |
| 2nd | 2 hours |
| 3rd | 4 hours |
| … | … |
| 8th | 128 hours |
| 9th and later | 168 hours (a week) |

The count of a client's bans covers all jails. Each ban doubles the
previous one, whichever jail bans.
The client's bans are forgotten `-ban-max-duration` after its last ban
ended: a week later, it starts over at 1 hour. `DELETE /bans` resets the
count; bans added by hand neither count nor reset it. The count is in the audit event of the ban
(`ban_count`) and in the ban list (`count`).

`-ban-max-duration` must not be shorter than any jail's duration.

## The ban list file

With `-ban-state FILE`, the bans in effect, and the ban counts of repeat
offenders, are kept in a JSON file. PrismWAF loads it at startup and saves
it every 10 seconds if it changed, and once more at shutdown, after the
last requests have been answered.

```
level=INFO msg="ban list loaded" file=/var/lib/prismwaf/bans.json bans=12
...
level=INFO msg="shutting down"
level=INFO msg="ban list saved" file=/var/lib/prismwaf/bans.json bans=14
```

```json
{
  "version": 1,
  "bans": [
    {
      "client": "203.0.113.9/32",
      "jail": "manual",
      "since": "2026-12-11T10:39:44.302759857+09:00",
      "until": "2026-12-12T10:39:44.302759857+09:00",
      "count": 1,
      "event_id": "2d55c5d3f63d8114"
    }
  ]
}
```

- **Writing:** the file is replaced atomically, through a temporary file
  in the same directory, so a crash cannot leave half a file behind. It is
  created with mode `0600`. The directory must be writable by PrismWAF.
  PrismWAF writes the file once at startup, so that a directory it cannot
  write stops it then, not at the first ban.
- **Loading:** bans that have ended are dropped, and so are bans of
  clients that are now in `-rate-limit-exempt`. A ban keeps its jail and
  its end, even if the jail is no longer configured.
- **A file that is not valid JSON stops PrismWAF:** an attacker must not
  be able to reset the bans by breaking the file. Move it away to start
  without bans.
- **One file per instance.** Instances do not share bans, so do not point
  several instances at one file. See [Limitations](#limitations).
- **In a container,** put the file on a volume, e.g.
  `-ban-state /data/bans.json` with `/data` mounted.

## The administration API

`-ban-admin-listen ADDR` serves the ban list on a listener of its own. Its
requests are not inspected and need no authentication. Listen on the
loopback address, or on an address that only your administrators can
reach. Never listen on the public listener's network.

### Listing the bans

```sh
curl -s http://127.0.0.1:9092/bans
```

```json
{"jails":[{"name":"default","reasons":["*"],"rule":"300/1m for 10m"},{"name":"attacks","reasons":["api","crs","signature"],"rule":"5/10m for 1h"},{"name":"bots","reasons":["bot"],"rule":"30/1m for 10m"}],"max_duration":"168h","bans":[{"client":"127.0.0.1/32","jail":"attacks","since":"2026-12-11T10:39:44.265690257+09:00","until":"2026-12-11T11:39:44.265690257+09:00","retry_after":3600,"count":1,"event_id":"8f259d5be3afe645"}]}
```

The bans that end first come first. `event_id` is the audit event of the
ban; find the client's rejections with
`jq 'select(.client_ip == "127.0.0.1")' audit.log`.

### Adding a ban by hand

```sh
curl -s -X POST 'http://127.0.0.1:9092/bans?client=203.0.113.9&duration=24h'
```

```json
{"client":"203.0.113.9/32","jail":"manual","since":"2026-12-11T10:39:44.302759857+09:00","until":"2026-12-12T10:39:44.302759857+09:00","retry_after":86400,"count":1,"event_id":"2d55c5d3f63d8114"}
```

- **Banning an IPv6 address** bans its `/64`.
- **Ranges:** to ban a whole range, use a firewall or [geo
  filtering](geo-filtering.md); ranges other than a `/32` for IPv4 and a `/64` for
  IPv6 are refused.
- **Existing bans:** a ban by hand replaces the client's ban.
- **Exempt clients:** a client in `-rate-limit-exempt` cannot be banned.
- **Logging:** the operational log has `msg="client banned by hand"`;
  there is no audit event, as there is no request.

### Removing a ban

```sh
curl -s -X DELETE 'http://127.0.0.1:9092/bans?client=127.0.0.1'
```

```json
{"client":"127.0.0.1/32","unbanned":true}
```

The client's counts in all jails and its ban count are reset too. A
client that was not banned gets `404` with `"unbanned":false`.

### Errors

Errors are answered with `400` and a message:

| Request | Answer |
|---------|--------|
| `client=203.0.113.0/24` | `{"error":"client \"203.0.113.0/24\": use an IP address, or a /32 for IPv4 and a /64 for IPv6"}` |
| `client=example.com` | `client "example.com": not an IP address, ...` |
| `POST` without `duration` | `{"error":"duration must be a duration, e.g. 30m or 24h"}` |
| `client=10.0.0.1` in `-rate-limit-exempt` | `client 10.0.0.1/32 is exempt from bans (-rate-limit-exempt)` |

## Audit events and logs

A ban starts with one audit event of reason `ban`. Its `rate_limit` has
the following fields:

- **`jail`:** the jail that banned the client.
- **`rule`:** the jail's rule.
- **`retry_after`:** the duration of this ban, in seconds.
- **`ban_count`:** the number of the client's bans in a row.

The requests rejected during the ban share the event's ID and are not
logged.

```json
{"id":"8f259d5be3afe645","client_ip":"127.0.0.1","action":"block","reason":"ban","message":"Blocked: client 127.0.0.1/32 is banned after too many rejected requests, rule 5/10m for 1h of jail attacks; retry after 3600s.","rate_limit":{"rule":"5/10m for 1h","client":"127.0.0.1/32","retry_after":3600,"jail":"attacks","ban_count":1},"...":"..."}
```

```sh
# Bans per jail
jq -r 'select(.reason == "ban") | .rate_limit.jail' audit.log | sort | uniq -c
# Repeat offenders
jq -r 'select(.reason == "ban" and .rate_limit.ban_count > 1) | [.time, .rate_limit.client, .rate_limit.ban_count] | @tsv' audit.log
# What a client did before its ban
jq -r 'select(.client_ip == "127.0.0.1") | [.time, .reason, .request.uri] | @tsv' audit.log
```

At startup, PrismWAF logs the jails:

```
level=INFO msg="denial of service protection" ... ban="default=300/1m for 10m, attacks:api,crs,signature=5/10m for 1h, bots:bot=30/1m for 10m"
```

With `-ban` alone, `ban="300/1m for 10m"`, as before jails existed.

## Rolling out

1. **Watch what would be banned.** Run without jails, or in detection
   mode, and count the rejections of each client per reason:

   ```sh
   jq -r 'select(.action == "block") | [.client_ip, .reason] | @tsv' audit.log | sort | uniq -c | sort -rn | head
   ```

2. **Fix false positives first.** A real user who triggers a CRS rule
   five times would be banned for an hour. See [the CRS
   guide](crs.md) and exclude the rule or the path.
3. **Exempt your own networks** with `-rate-limit-exempt`: offices,
   monitoring, load tests and partners' servers.
4. **Start with short bans**, e.g. `for 10m` without
   `-ban-max-duration`. Raise them once the bans look right.
5. **Keep the administration listener** at hand to remove a wrong ban:
   `DELETE /bans?client=...`.

## Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| Nobody is banned | Detection mode; the rejections are not of the jail's reasons; the client is exempt | Check `mode=block` at startup and the reasons of the rejections in the audit log |
| Everybody is banned at once | All clients come through a load balancer, and PrismWAF counts its address | Set [`-trusted-proxies`](audit-log.md#client-ip) |
| A user is banned for one attack | The jail's `N` is 1, or the attacks came in a burst from a page that the CRS misreads | Raise `N`, fix the false positive, `DELETE /bans` |
| Bans last much longer than the jail says | `-ban-max-duration`: the client is a repeat offender | Check `ban_count`; `DELETE /bans` resets it |
| `curl` gets `connection reset by peer` | The client is banned: new connections are closed when accepted | `GET /bans` |
| Bans are gone after a restart | No `-ban-state`, or each restart uses a new container without a volume | Set `-ban-state` on a volume |
| PrismWAF does not start: `-ban-state: ... invalid ban list` | The file is not JSON, e.g. edited by hand | Fix or move away the file |
| PrismWAF does not start: `-ban-state: open ...: permission denied` | The directory is not writable | Give PrismWAF's user the directory |
| `level=WARN msg="ban list is full; not banning more clients"` | More than `-rate-limit-max-clients` clients are banned, e.g. a distributed attack | The new clients are still rate limited; raise `-rate-limit-max-clients` if this happens without an attack |
| `-ban-max-duration 1h0m0s is shorter than the ban duration of jail ...` | A jail bans for longer than the maximum | Raise `-ban-max-duration` |

## Limitations

- **Bans are per instance.** Several instances behind a load balancer each
  count and ban on their own, so a client is banned on each instance
  after its rejections there. Share nothing between instances: each needs
  its own `-ban-state` file. To ban on all instances, `POST /bans` to each
  of them, or block the address at the load balancer.
- **No firewall.** A banned TCP peer still completes the TCP handshake,
  which costs the kernel little; its connection is then closed before
  TLS. Against floods of connections, use a firewall or your provider's
  DDoS protection (see [Limitations and network-level
  attacks](ddos.md#limitations-and-network-level-attacks)).
- **No actions.** PrismWAF does not run commands or call webhooks when it
  bans. Read the `ban` events from the audit log, or poll `GET /bans`.
- **IPv6 is banned by `/64`**, like the rate limits count it: one client
  usually has a whole `/64`.
