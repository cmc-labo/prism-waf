# Caching

PrismWAF can keep the responses of the backend in memory and answer
repeated requests itself, like a node of a CDN. The backend decides what
is cached with its `Cache-Control` headers; PrismWAF only stores what a
shared cache may store and is careful with anything that could be
personal.

```sh
prismwaf -backend http://127.0.0.1:3000 \
  -cache -cache-path "/static/*" -cache-path "/images/*" \
  -cache-stale-if-error 1h -cache-compress \
  -cache-admin-listen 127.0.0.1:9091
```

- [Options](#options)
- [What is cached](#what-is-cached)
- [Responses](#responses)
- [Expired responses](#expired-responses)
- [Compression](#compression)
- [Purging and counts](#purging-and-counts)
- [With the other protections](#with-the-other-protections)
- [Limitations](#limitations)

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `-cache` | `false` | Cache responses in memory |
| `-cache-size` | `256MB` | Memory for cached responses; the least recently used are removed first. Units `KB`, `MB`, `GB` (powers of 1024) |
| `-cache-max-object` | `10MB` | Largest response body that is cached; larger responses are passed on |
| `-cache-path` | (all paths) | Path whose responses may be cached, e.g. `/static/*` (`*` at the end for a prefix); repeatable |
| `-cache-stale-while-revalidate` | `0` | How long after a response expires it is still served while it is [fetched again](#expired-responses) in the background, for responses without `stale-while-revalidate`, e.g. `1m` |
| `-cache-stale-if-error` | `0` | How long after a response expires it is [served when the backend fails](#expired-responses), for responses without `stale-if-error`, e.g. `1h` |
| `-cache-compress` | `false` | [Compress](#compression) text responses with gzip for clients that accept it |
| `-cache-admin-listen` | (none) | Address of a separate listener to [purge](#purging-and-counts) the cache and read its counts, e.g. `127.0.0.1:9091` |

The other `-cache-*` options require `-cache`. Each PrismWAF process has
its own cache; it is empty after a restart.

## What is cached

A response is stored when all of these hold:

| Condition | Why |
|-----------|-----|
| The request is a `GET`, without `Range` or `Upgrade`, to a `-cache-path` | Other methods change data; partial content and WebSockets go to the backend |
| The status is `200`, `203`, `204`, `300`, `301`, `308`, `404` or `410` | Errors of the backend and temporary redirects are not kept |
| The response has a lifetime: `s-maxage`, else `max-age`, else `Expires` | Nothing is cached by guessing; the backend's `Age` is subtracted |
| No `no-store`, `private` or `no-cache` in `Cache-Control` | The backend forbids it, or wants every use checked |
| No `Set-Cookie` | A cookie belongs to one user |
| No `Vary: *` | It cannot be told which requests may get the response |
| The body is at most `-cache-max-object` and complete | A response cut short is passed on but not stored |

**Credentials.** Requests with a `Cookie` or `Authorization` header are
usually personal. A response to such a request is stored, and a stored
response is served to such a request, only if the backend marks it as
shared with `public` or `s-maxage`. Other requests with credentials go to
the backend, so a logged-in user does not get a page made for someone
else, or for nobody. Browsers send cookies with every request to a site,
so for static files that should be cached for everyone, send
`Cache-Control: public, max-age=...`.

Responses are stored per host and URL including the query, and, for
backends that send `Vary`, per value of the named request headers, e.g.
`Vary: Accept-Encoding`. A `HEAD` request is answered from a stored `GET`
response; its own response is not stored.

The `Cache-Control` of requests is ignored, as at most CDNs: a client
cannot make requests skip the cache, e.g. to put load on the backend.
[Purge](#purging-and-counts) a response to get a new one before it
expires.

When several requests for a missing response arrive at once, one goes to
the backend and the others wait for its response. If the response cannot
be stored, the others go to the backend as soon as that is known.

### Example headers of the backend

| Content | `Cache-Control` |
|---------|-----------------|
| Versioned static files (`app.3f2a.js`) | `public, max-age=31536000, immutable` |
| Images and other static files | `public, max-age=86400` |
| Pages that are the same for everyone, cached here for a minute | `public, s-maxage=60, max-age=0` |
| Pages for logged-in users | `private` or `no-store` |

## Responses

Every response to a request that the cache saw has an `X-Cache` header:

| `X-Cache` | Meaning |
|-----------|---------|
| `HIT` | From the cache; `Age` says how many seconds it has been stored (and was old at the backend) |
| `MISS` | From the backend; stored if it may be |
| `REVALIDATED` | From the cache, after the backend confirmed the expired response with `304` |
| `STALE` | An expired response from the cache: while it is fetched again, or because the backend failed |
| `BYPASS` | Not cacheable: another method, a path that is not cached, a `Range` or `Upgrade` request |

PrismWAF answers `If-None-Match` and `If-Modified-Since` with
`304 Not Modified` from the stored `ETag` and `Last-Modified`. To store a
missing response, it asks the backend for the whole response without the
conditions, and evaluates them itself.

## Expired responses

An expired response is not thrown away at once:

| Case | What PrismWAF does | `X-Cache` |
|------|--------------------|-----------|
| The response has an `ETag` or `Last-Modified` | Asks the backend with `If-None-Match` / `If-Modified-Since`. On `304`, the stored body is served and stored again with the headers of the `304`, without the backend sending it again | `REVALIDATED` |
| Within its stale-while-revalidate time | Serves it at once, and fetches it again in the background (one request to the backend at a time) | `STALE` |
| The backend answers `500`, `502`, `503` or `504`, or cannot be reached, within its stale-if-error time | Serves it instead of the error. Requests that waited for the same response get it too, without asking the backend again | `STALE` |

The times come from the response, as in
[RFC 5861](https://www.rfc-editor.org/rfc/rfc5861), and else from
`-cache-stale-while-revalidate` and `-cache-stale-if-error`, which are off
by default:

```
Cache-Control: public, max-age=60, stale-while-revalidate=30, stale-if-error=86400
```

`must-revalidate` and `proxy-revalidate` forbid serving the response
expired; it is still revalidated. A directive in the response is used
even if it is shorter than the option, e.g. `stale-if-error=0` turns it
off for that response. The credential rules apply as for fresh
responses. A response that is replaced by one that may not be stored, e.g.
now with `no-store`, is removed.

Expired responses with an `ETag` or `Last-Modified` stay in memory until
they are revalidated, purged or pushed out by newer responses.

## Compression

With `-cache-compress`, PrismWAF compresses each cached response once
with gzip when it is stored, and sends the compressed copy to clients
whose `Accept-Encoding` allows `gzip`; other clients get the original.
Responses are compressed if they are at least 1 KiB, not yet compressed
by the backend (no `Content-Encoding`), without `no-transform`, and of a
type that compresses well: `text/*`, JSON, JavaScript, XML, `*+json`,
`*+xml` (such as SVG), WebAssembly, icons and fonts. Images, video and
archives are already compressed.

Both copies get `Vary: Accept-Encoding`; the compressed one has a weak
`ETag` (`W/"..."`), as at nginx, which `If-None-Match` still matches. The
copy counts towards `-cache-size`. Responses that are not cached are not
compressed.

## Purging and counts

With `-cache-admin-listen`, a separate listener, which clients do not
reach, serves:

```sh
# Remove one path, a prefix, or everything; host= limits it to one host
curl -X POST 'http://127.0.0.1:9091/cache/purge?path=/static/app.js'
curl -X POST 'http://127.0.0.1:9091/cache/purge?path=/static/*&host=www.example.com'
curl -X POST 'http://127.0.0.1:9091/cache/purge?path=/*'
# {"purged":12}

curl http://127.0.0.1:9091/cache/stats
# {"entries":431,"size":18874368,"max_size":268435456,"hits":90211,"misses":3120,"bypasses":15022,"evictions":0,"stale":12,"revalidated":340}
```

A purge removes the responses of all query strings of a path. It is
logged as `msg="cache purged"`. Listen on a loopback or internal address
only: the listener has no authentication. With several PrismWAF processes,
purge each of them.

## With the other protections

The cache is behind the WAF, in front of the backend:

```
client → geo filtering, rate limits, bot protection, signatures, CRS, API protection → cache → backend
```

- Every request is inspected before the cache, so an attack on a cached
  URL is still blocked and logged, and blocked responses, challenges and
  other responses of PrismWAF itself are never cached.
- Requests answered from the cache count towards the rate limits and the
  other limits like any request.
- In detection mode, requests are served from the cache as usual.
- PrismWAF passes `X-Prismwaf-Country` and the `X-Prismwaf-Bot-*` headers
  to the backend. If the backend changes a cacheable response by them, it
  must name them in `Vary`, or one country's or client's response is
  served to all.

## Limitations

- Memory only: the cache is lost at a restart and is not shared between
  processes.
- Only gzip: no Brotli or zstd. A backend that compresses by
  `Accept-Encoding` itself should send `Vary: Accept-Encoding`.
- While the backend is down, every request for an expired response still
  tries the backend first (one at a time per URL) before it gets the
  stale response.
- `Range` requests always go to the backend, so large media files are best
  served from elsewhere.
- Only `-cache-max-object` limits a single response; a backend that sends
  many large cacheable responses can push out the others.
