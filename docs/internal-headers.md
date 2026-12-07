# Headers for the backend

PrismWAF tells the backend what it found out about each request in
`X-Prismwaf-*` request headers, such as the client's country or bot score.
This page lists them, says when they are set, and explains how PrismWAF
keeps clients from forging or removing them, and what the backend must do
to rely on them.

- [The headers](#the-headers)
- [Standard forwarding headers](#standard-forwarding-headers)
- [How the headers are protected](#how-the-headers-are-protected)
- [Using them in the backend](#using-them-in-the-backend)
- [In the Go library](#in-the-go-library)
- [Tests](#tests)

## The headers

| Header | Set with | Value | Absent when |
|--------|----------|-------|-------------|
| `X-Prismwaf-Country` | `-geo-db` ([geo filtering](geo-filtering.md#the-country-for-the-backend-and-in-audit-events)) | ISO country code, e.g. `JP`; `XX` for a public address that the database does not know | The client has a private, loopback or shared address |
| `X-Prismwaf-Bot-Score` | `-bot-protection` ([bot protection](bot-protection.md#passing-the-score-to-the-backend)) | `0` (nothing suspicious) to `100` (certainly a bot) | Never with bot protection |
| `X-Prismwaf-Bot-Category` | `-bot-protection` | A [category](bot-protection.md#categories), e.g. `browser`, `search_engine` | Never with bot protection |
| `X-Prismwaf-Bot-Verified` | `-bot-protection` | `true` for a bot [verified with DNS](bot-protection.md#verified-bots), else `false` | Never with bot protection |

The bot headers are also set for exempt paths and clients, for clients
with a clearance cookie, and in detection mode for clients that would have
been challenged. Requests that PrismWAF answers itself (blocked requests,
challenges, the challenge verification path) never reach the backend.

Header names are case-insensitive; Go spells them `X-Prismwaf-Country`,
other documents may write `X-PrismWAF-Country`.

## Standard forwarding headers

PrismWAF is a reverse proxy, and sets the usual headers as well:

| Header | Value |
|--------|-------|
| `X-Forwarded-For` | The `X-Forwarded-For` of the request, if any, with the address of the TCP peer added at the end. Only the last entry was added by PrismWAF; the ones before it come from the client or from proxies in front of PrismWAF |
| `X-Forwarded-Host` | The `Host` of the request; a value sent by the client is replaced |
| `X-Forwarded-Proto` | `http` or `https`, how the client connected to PrismWAF; replaced as well |
| `Host` | Kept as the client sent it, for backends with virtual hosts |

PrismWAF itself only trusts `X-Forwarded-For` from `-trusted-proxies`
([Client IP](audit-log.md#client-ip)). A backend that needs the client
address should do the same: take the entries from the right, and stop at
the first one that is not PrismWAF or a proxy in front of it.

## How the headers are protected

Before anything else, PrismWAF changes every request in two ways:

1. **Client values are removed.** Every request header that starts with
   `X-Prismwaf-` is deleted, whether the feature that sets it is on or
   not. Names written with `_` instead of `-`, such as
   `X_Prismwaf_Country`, are deleted too, because CGI, PHP and nginx with
   `underscores_in_headers` read them as the same header.
2. **Clients cannot have them dropped.** A proxy removes the headers named
   in `Connection` (they are meant for one hop only). Go's reverse proxy
   does this after PrismWAF set its headers, so a client could send
   `Connection: X-Prismwaf-Bot-Score` to keep the bot score from the
   backend. PrismWAF removes `X-Prismwaf-*` names from `Connection`, and
   the header itself if nothing else is left in it.

Then the enabled features set their headers. As a result, the backend sees
an `X-Prismwaf-*` header only if PrismWAF set it, and sees every header
that PrismWAF set.

| Client sends | Backend gets (geo filtering and bot protection on) | Backend gets (both off) |
|--------------|-----------------------------------------------------|-------------------------|
| `X-Prismwaf-Country: JP` from a US address | `X-Prismwaf-Country: US` | nothing |
| `X-Prismwaf-Bot-Verified: true` | `X-Prismwaf-Bot-Verified: false` | nothing |
| `X_Prismwaf_Bot_Verified: true` | `X-Prismwaf-Bot-Verified: false` | nothing |
| `Connection: X-Prismwaf-Bot-Score` | `X-Prismwaf-Bot-Score: 60` (the real score) | nothing |
| `Connection: keep-alive, X-Prismwaf-Country` | `X-Prismwaf-Country: US`; `keep-alive` is handled as usual | nothing |

The prefix belongs to PrismWAF: do not use `X-Prismwaf-*` for your own
headers between the client and the backend, since they are removed.

## Using them in the backend

The headers are only trustworthy if every request passes PrismWAF. Make
sure that:

- **The backend is not reachable directly.** Let it listen on
  `127.0.0.1`, on a private network or inside the pod of a
  [sidecar](deployment.md#sidecar), or allow only PrismWAF's address in a
  firewall. A client that reaches the backend directly can send any
  header.
- **Nothing between PrismWAF and the backend adds them.** Another proxy
  behind PrismWAF should pass them unchanged.
- **The values are treated as hints, not as authentication.** A country is
  where the address is registered, which a VPN changes; a bot score is an
  estimate. Use them to choose a language, to ask for a CAPTCHA or to hide
  expensive parts of a page, not to grant access.
- **Responses that depend on them are cached correctly.** If the backend
  changes a response by a header, it must name the header in `Vary`, for
  PrismWAF's [cache](caching.md#with-the-other-protections) and for every
  other cache, e.g. `Vary: X-Prismwaf-Country`.

Reading them, e.g. in Go:

```go
func handler(w http.ResponseWriter, r *http.Request) {
	country := r.Header.Get("X-Prismwaf-Country") // "" for private addresses or without -geo-db
	score, err := strconv.Atoi(r.Header.Get("X-Prismwaf-Bot-Score"))
	if err != nil {
		score = 0 // without bot protection
	}
	verified := r.Header.Get("X-Prismwaf-Bot-Verified") == "true"

	if score >= 30 && !verified {
		// e.g. require a CAPTCHA on this form
	}
	_ = country
}
```

The [backend example](../examples/backend/main.go) prints every header it
gets, which shows what PrismWAF sends:

```sh
go run ./examples/backend -listen 127.0.0.1:8081 &
# -mode detect, so that curl is not challenged
go run ./cmd/prismwaf -backend http://127.0.0.1:8081 -bot-protection -bot-verify=false -mode detect &
curl -H 'X-Prismwaf-Bot-Verified: true' -H 'Connection: X-Prismwaf-Bot-Score' \
  -A 'Mozilla/5.0' http://127.0.0.1:8080/ | grep Prismwaf
# X-Prismwaf-Bot-Category: unknown
# X-Prismwaf-Bot-Score: 30
# X-Prismwaf-Bot-Verified: false
```

The forged `Verified` is replaced, and the score arrives although the
client named it in `Connection`.

## In the Go library

The [library](library.md#geo-filtering-and-bot-protection) sets the same
headers for the handlers it wraps: the country with `Options.Geo`, the bot
headers with `Options.Bot`. The package has constants for their names,
`prismwaf.HeaderCountry`, `HeaderBotScore`, `HeaderBotCategory` and
`HeaderBotVerified`.

Its middleware removes `X-Prismwaf-*` headers (and `_` spellings) sent by
clients first, also when the features are off, so handlers never see
forged values. There is no `Connection` problem: the middleware calls the
handlers directly, without a proxy that removes headers. It leaves
`X-Forwarded-For` and the other headers alone.

The same rules apply as for a backend: if the program can also be reached
without the middleware, e.g. on a second listener, handlers there can be
sent any header.

## Tests

| Test | What it checks |
|------|----------------|
| `TestStripInternalHeaders` (`internal/waf`) | Removal of `X-Prismwaf-*` and `_` spellings; `Connection` tokens removed, other tokens kept, the header deleted when empty |
| `TestInternalHeaders` (E2E) | Through the real proxy: with bot protection, `Connection` cannot drop the score; with the features off, forged values do not reach the backend |
| `Example_internalHeaders`, `Example_botProtection` (`prismwaf`) | The library removes forged headers and sets the bot headers |
| `TestGeo`, `TestGeoLookupOnly`, `TestBot`, `TestBotDetect` (`prismwaf`) | The library sets the country (also behind a trusted proxy) and replaces forged values; blocks countries; challenges curl, accepts the solution and lets the client through with its cookie; detection mode |

See the [security review](testing.md#security-review) for how these
problems were found.
