# Signature detection

Each request is checked against the built-in signatures in
[`internal/waf/signature.go`](../internal/waf/signature.go). A signature is
either a case-insensitive substring or an [RE2](https://github.com/google/re2/wiki/Syntax)
regular expression, so variants such as `UNION(SELECT …)`, `' || 1=1` or
`<svg/onload=…>` are covered by a single rule. RE2 runs in linear time, so a
signature cannot be abused for ReDoS. A request is blocked when a signature
matches any of the following:

- the URL path
- the query string
- any header value
- the request body; JSON and XML bodies value by value (see below)

Before matching, every value is normalized so that encoded or obfuscated
payloads are detected (see [`internal/normalize`](../internal/normalize)):

| Evasion technique              | Example                      | Normalized    |
|--------------------------------|------------------------------|---------------|
| URL encoding (nested)          | `%253Cscript`                | `<script`     |
| IIS `%u` encoding              | `%u003Cscript`               | `<script`     |
| HTML entities                  | `&lt;` `&#60;` `&#x3c;`      | `<`           |
| JavaScript / JSON escapes      | `\x3c` `\u003c`              | `<`           |
| Overlong UTF-8                 | `%c0%ae%c0%ae/`              | `../`         |
| Fullwidth / compatibility (NFKC) | `＜ｓｃｒｉｐｔ＞`             | `<script>`    |
| Mixed case                     | `UnIoN SeLeCt`               | `union select`|
| NUL and zero-width characters  | `<scr%00ipt>`                | `<script>`    |
| Control characters as spaces   | `union%01select`             | `union select`|
| Backslashes, `//`, `/./`       | `..\..\windows`              | `../../windows` |
| Whitespace variations          | `union%09%0aselect`          | `union select`|
| SQL comments                   | `union/**/select`            | `union select`|
| Log4j nested lookups           | `${${lower:j}ndi:`           | `${jndi:`     |

Decoders are applied repeatedly (up to five rounds) until the value stops
changing, so combinations such as URL-encoded HTML entities are unwrapped too.
Malformed escapes such as `%zz` are left as-is instead of aborting decoding.

Each value is matched in several forms:

| Form              | Purpose                                                        |
|-------------------|----------------------------------------------------------------|
| Raw (lowercased)  | Baseline                                                       |
| Normalized        | Decoded and canonicalized as above                             |
| Comments → spaces | `union/**/select` → `union select`                             |
| Keywords joined   | Undoes keyword splitting: `un/**/ion` → `union`, `'al'+'ert'` → `alert`, `c'a't` → `cat`, `c$@at` → `cat`, `cat${IFS}x` → `cat x`, `w^hoami` → `whoami` |
| Base64-decoded    | Tokens of 12+ Base64 / Base64url characters that decode to printable text are decoded and run through all of the above. Matches are logged with `base64=true`. |

Signature patterns should therefore be written in normalized form.

Large inputs are expensive to scan with regular expressions, so a signature
can declare `Keywords`: substrings that every match must contain. The regex
only runs when one of them is present, which makes typical inspection about
10× faster.

## Built-in signatures

Each audit event names the signature in `rule.id` and what it detects in
`rule.description`; the event's `message` puts it in a sentence (see
[Audit log](audit-log.md#audit-log)).

| ID | Category | Detects |
|----|----------|---------|
| `SQLI-001` | `sqli` | SQL tautology that makes a condition always true, such as ' OR '1'='1 |
| `SQLI-002` | `sqli` | UNION SELECT that appends the results of another query |
| `SQLI-003` | `sqli` | stacked SQL statement that drops data or runs a stored procedure, such as '; DROP TABLE |
| `SQLI-004` | `sqli` | access to database system tables, such as information_schema |
| `SQLI-005` | `sqli` | time-based blind SQL injection, such as SLEEP() or WAITFOR DELAY |
| `SQLI-006` | `sqli` | SQL file access or error-based extraction, such as LOAD_FILE() or EXTRACTVALUE() |
| `SQLI-007` | `sqli` | quote followed by an SQL comment that cuts off the rest of the query, such as admin'-- |
| `XSS-001` | `xss` | &lt;script&gt; tag |
| `XSS-002` | `xss` | javascript:, vbscript: or data:text/html URL |
| `XSS-003` | `xss` | HTML tag with an event handler, such as &lt;img onerror=...&gt; |
| `XSS-004` | `xss` | quote that breaks out of an HTML attribute into an event handler, such as " onmouseover= |
| `XSS-005` | `xss` | tag that embeds active content: &lt;iframe&gt;, &lt;object&gt;, &lt;embed&gt; or &lt;applet&gt; |
| `XSS-006` | `xss` | JavaScript call typical of XSS payloads, such as alert() or document.cookie |
| `PT-001` | `path-traversal` | parent directory reference ../ that leaves the intended directory |
| `PT-002` | `path-traversal` | well-known system file, such as /etc/passwd or win.ini |
| `CMDI-001` | `command-injection` | shell command after a command separator, such as ; cat /etc/passwd or $(curl ...) |
| `CMDI-002` | `command-injection` | invocation of a shell, such as /bin/sh, cmd.exe /c or powershell - |
| `XXE-001` | `xxe` | XML external entity or external DTD (SYSTEM or PUBLIC) |
| `XXE-002` | `xxe` | XML entity built from other entities, as in entity expansion ("billion laughs") |
| `XXE-003` | `xxe` | XInclude, which can include local files |
| `JNDI-001` | `jndi-injection` | JNDI lookup ${jndi:...} that exploits Log4Shell (CVE-2021-44228) |

## JSON and XML bodies

Bodies with a JSON content type (`application/json`, `application/*+json`)
or an XML content type (`application/xml`, `text/xml`, `application/*+xml`
such as SOAP) are parsed, and every value is inspected on its own instead
of the body as a whole:

| Format | Inspected values | Example `match.field` |
|--------|------------------|-----------------------|
| JSON | Every string value and object key, including duplicate keys | `$.user.name`, `$.items[2]`, `$["a.b"]` |
| XML | Element text, attribute values, start tags (names only, to catch event handler attributes), comments, processing instructions, the DOCTYPE | `/order/item`, `/order/item/@id`, `/order/comment()`, `<!DOCTYPE>` |

This has three benefits:

- **Fewer false positives.** JSON and XML syntax around values can complete
  a pattern that no value contains: `{"filter":"and price>100"}` looks like
  `" and price>100` (SQL injection) to a raw scan, but the value alone is
  harmless.
- **Better detection.** Patterns that require the end of a value, such as
  `admin'--` or `; id`, now match inside a document. Escapes are decoded by
  the parser, and XML text is joined across CDATA sections, entity
  references and comments, so `<![CDATA[<scr]]><![CDATA[ipt>]]>` is
  inspected as `<script>`.
- **Precise audit events.** `match.field` names the value that matched and
  `match.value` holds its decoded content.

A body that is not valid UTF-8 or does not parse, for example truncated
JSON, a payload after the document, or an XML entity that only a DTD can
define, is inspected as a whole as before, so a malformed document cannot
hide a payload. Bodies with other content types are always inspected as a
whole.

XML bodies are also checked for XML external entity (XXE) attacks: external
entities and DTDs (`<!ENTITY x SYSTEM "…">`), entity expansion ("billion
laughs") and XInclude. These signatures apply to all other locations too.

## GraphQL and gRPC

On [GraphQL endpoints](api-protection.md#graphql), each string argument of
a query is inspected on its own, like a JSON value, so that a payload at
the end of an argument is found although the query goes on after it
(`match.location` `graphql`, `match.field` e.g. `user(name)`).

[gRPC calls](api-protection.md#grpc) are inspected message by message
while they stream: each string of a protobuf message, decoded with its
type from a descriptor set or guessed without one (`match.location`
`grpc`, `match.field` e.g. `[0].filter.name`). gRPC messages are not
subject to the body limit as a whole; `-max-body` applies to each message.

## Body size

Request bodies are buffered in memory for inspection. Bodies larger than
`-max-body` (default 128 KiB, the same as ModSecurity's default for bodies
without files) are rejected with `413 Request Entity Too Large` rather than
partially inspected. Inspection cost grows with body size; a body crafted
to defeat the keyword prefilters takes about 100 ms of CPU at 128 KiB,
whether it is inspected raw or as JSON or XML, so raise the limit with
care.

### Compressed bodies

A request body with `Content-Encoding: gzip` (or `x-gzip`) or `deflate`,
also both, is decompressed for inspection, as the backend may decompress
it; it is forwarded as it was sent. The decompressed body must also fit in
`-max-body`, so a small "zip bomb" gets `413`. A body with another
encoding, such as `br` or `zstd`, or more than two, cannot be inspected and
gets `415 Unsupported Media Type` (`reason` `unsupported_encoding`); a body
that does not decompress gets `400 Bad Request` (`invalid_encoding`). In
detection mode, both are logged and forwarded. With the CRS, its rule
920450 rejects every request with `Content-Encoding`; if you remove that
rule, the CRS inspects the decompressed body too.

The built-in signatures cover common payloads and their usual variations,
but no signature set is complete. Treat them as a baseline, not complete
protection.

For broader coverage, the built-in signatures can be combined with the
OWASP Core Rule Set; see [OWASP Core Rule Set](crs.md).
