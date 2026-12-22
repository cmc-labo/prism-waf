package main

import (
	"fmt"
	"net/url"
	"strings"
)

// A pattern is a kind of traffic: the requests that the load generator
// sends in turn.
type pattern struct {
	name, desc string
	keepAlive  bool
	// latency reports whether the pattern is also measured at fixed rates.
	latency bool
	build   func(host string, keepAlive bool) [][]byte
}

// A ruleset is a configuration of PrismWAF, or no PrismWAF at all.
type ruleset struct {
	name, desc string
	// direct sends the load to the backend, without PrismWAF.
	direct bool
	// goProxy runs a minimal Go reverse proxy instead of PrismWAF.
	goProxy bool
	tls     bool
	args    func(e *env) []string
	// modsec runs ModSecurity in a container instead of PrismWAF.
	modsec *modsec
	// nginx runs nginx alone in a container instead of PrismWAF.
	nginx *plainNginx
	// coraza, if positive, runs the go-proxy behind Coraza's own
	// middleware with the CRS at this paranoia level instead of PrismWAF.
	coraza int
	// exclusions loads crsExclusions into coraza.
	exclusions bool
	// patterns limits the patterns, for rulesets that only make sense
	// with some.
	patterns []string
}

// browserHeaders are the headers of a recent Chrome, so that bot
// protection lets the requests pass, as it would a real user's.
func browserHeaders(i int, accept string) []string {
	return []string{
		"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Accept: " + accept,
		"Accept-Language: ja,en-US;q=0.9,en;q=0.8",
		"Accept-Encoding: gzip, deflate, br, zstd",
		`Sec-CH-UA: "Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
		"Sec-CH-UA-Mobile: ?0",
		`Sec-CH-UA-Platform: "Windows"`,
		"Sec-Fetch-Mode: navigate",
		"Sec-Fetch-Site: same-origin",
		"Referer: https://shop.example/products",
		fmt.Sprintf("Cookie: session=%016x; theme=dark; consent=1", uint64(i)*0x9e3779b97f4a7c15),
		// A client behind a load balancer: one of 500 addresses in two
		// countries. Only the "full" ruleset trusts it.
		"X-Forwarded-For: " + clientIP(i),
	}
}

func clientIP(i int) string {
	if i%2 == 0 {
		return fmt.Sprintf("203.0.113.%d", i%250+1)
	}
	return fmt.Sprintf("198.51.100.%d", i%250+1)
}

const (
	acceptHTML = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
	acceptJSON = "application/json, text/plain, */*"
)

// variants is the number of distinct requests per pattern.
const variants = 256

var searchTerms = []string{"running shoes", "trail running", "rain jacket", "wool socks", "backpack 30l", "water bottle", "headlamp", "yoga mat"}

func pageGET(i int, host string, keepAlive bool) []byte {
	paths := []string{"/", "/products/" + fmt.Sprint(1000+i%500), "/category/outdoor", "/static/app.js", "/about"}
	return buildRequest("GET", paths[i%len(paths)], host, browserHeaders(i, acceptHTML), nil, keepAlive)
}

func searchGET(i int, host string, keepAlive bool) []byte {
	q := url.Values{
		"q":        {searchTerms[i%len(searchTerms)]},
		"category": {[]string{"sports", "outdoor", "apparel"}[i%3]},
		"page":     {fmt.Sprint(1 + i%5)},
		"sort":     {[]string{"price", "-rating", "newest"}[i%3]},
		"limit":    {"20"},
	}
	return buildRequest("GET", "/api/search?"+q.Encode(), host, browserHeaders(i, acceptJSON), nil, keepAlive)
}

// orderJSON returns an order with n items, about 96 bytes each.
func orderJSON(i, n int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `{"customer":{"id":%d,"name":"Hanako Yamada","email":"hanako%d@example.jp","address":"1-2-3 Shibuya, Tokyo"},"currency":"JPY","items":[`, 10000+i, i)
	for k := range n {
		if k > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"sku":"SKU-%06d","name":"Trail running shoes, size %d","qty":%d,"price":%d.50,"gift":%t}`, (i*31+k)%999999, 22+k%8, 1+k%3, 1000+k*7%9000, k%5 == 0)
	}
	b.WriteString(`],"note":"Please deliver in the morning."}`)
	return []byte(b.String())
}

func jsonPOST(i, items int, host string, keepAlive bool) []byte {
	h := append(browserHeaders(i, acceptJSON), "Content-Type: application/json")
	return buildRequest("POST", "/api/orders", host, h, orderJSON(i, items), keepAlive)
}

func formPOST(i int, host string, keepAlive bool) []byte {
	body := url.Values{"username": {fmt.Sprintf("user%d@example.jp", i)}, "password": {fmt.Sprintf("correct-horse-%d", i)},
		"csrf_token": {fmt.Sprintf("%032x", uint64(i)*0x9e3779b97f4a7c15)}, "remember": {"on"}}.Encode()
	h := append(browserHeaders(i, acceptHTML), "Content-Type: application/x-www-form-urlencoded")
	return buildRequest("POST", "/login", host, h, []byte(body), keepAlive)
}

// attacks are blocked by the built-in signatures and the CRS.
var attacks = []struct{ method, target, body string }{
	{"GET", "/api/search?q=" + url.QueryEscape("1' OR '1'='1"), ""},
	{"GET", "/api/search?q=" + url.QueryEscape("1 UNION SELECT username, password FROM users--"), ""},
	{"GET", "/api/search?q=" + url.QueryEscape("<script>alert(document.cookie)</script>"), ""},
	{"GET", "/static/" + url.PathEscape("../../../etc/passwd"), ""},
	{"GET", "/api/search?q=" + url.QueryEscape("; cat /etc/passwd"), ""},
	{"POST", "/login", "username=" + url.QueryEscape("admin'--") + "&password=x"},
}

func attack(i int, host string, keepAlive bool) []byte {
	a := attacks[i%len(attacks)]
	h := browserHeaders(i, acceptHTML)
	var body []byte
	if a.body != "" {
		h = append(h, "Content-Type: application/x-www-form-urlencoded")
		body = []byte(a.body)
	}
	return buildRequest(a.method, a.target, host, h, body, keepAlive)
}

func repeat(f func(i int, host string, keepAlive bool) []byte) func(string, bool) [][]byte {
	return func(host string, keepAlive bool) [][]byte {
		reqs := make([][]byte, variants)
		for i := range reqs {
			reqs[i] = f(i, host, keepAlive)
		}
		return reqs
	}
}

var patterns = []pattern{
	{name: "get", desc: "GET of pages and static files, browser headers and cookies (~800 B)", keepAlive: true, latency: true, build: repeat(pageGET)},
	{name: "search", desc: "GET /api/search with 5 query parameters", keepAlive: true, latency: true, build: repeat(searchGET)},
	{name: "json-1k", desc: "POST /api/orders, JSON body of 1 KB", keepAlive: true, latency: true,
		build: repeat(func(i int, host string, ka bool) []byte { return jsonPOST(i, 9, host, ka) })},
	{name: "json-64k", desc: "POST /api/orders, JSON body of 64 KB (680 items)", keepAlive: true, latency: true,
		build: repeat(func(i int, host string, ka bool) []byte { return jsonPOST(i, 680, host, ka) })},
	{name: "form", desc: "POST /login, URL-encoded form", keepAlive: true, build: repeat(formPOST)},
	{name: "attack", desc: "Attacks (SQL injection, XSS, path traversal, command injection), one of 6 kinds is a login with admin'--", keepAlive: true, build: repeat(attack)},
	{name: "mixed", desc: "60 % pages, 25 % searches, 10 % JSON 1 KB, 4 % logins, 1 % attacks", keepAlive: true, latency: true,
		build: func(host string, ka bool) [][]byte {
			reqs := make([][]byte, 0, 400)
			for i := range 400 {
				switch r := i % 100; {
				case r < 60:
					reqs = append(reqs, pageGET(i, host, ka))
				case r < 85:
					reqs = append(reqs, searchGET(i, host, ka))
				case r < 95:
					reqs = append(reqs, jsonPOST(i, 9, host, ka))
				case r < 99:
					reqs = append(reqs, formPOST(i, host, ka))
				default:
					reqs = append(reqs, attack(i, host, ka))
				}
			}
			return reqs
		}},
	{name: "get-newconn", desc: "Like get, but a new connection for each request", keepAlive: false, build: repeat(pageGET)},
}

var rulesets = []ruleset{
	{name: "direct", desc: "No PrismWAF: the load generator sends to the backend", direct: true},
	{name: "go-proxy", desc: "A minimal Go reverse proxy (net/http/httputil) without inspection, on the CPU of PrismWAF: the cost of proxying alone", goProxy: true},
	{name: "builtin", desc: "Built-in signatures (default)", args: func(e *env) []string { return nil }},
	// The 64 KB JSON body has about 3,400 values, more than the default
	// -crs-max-args 1000, which rejects it with 400 before the rules.
	{name: "crs-pl1", desc: "OWASP CRS, paranoia level 1, -crs-max-args 4000", args: func(e *env) []string {
		return []string{"-engine", "crs", "-crs-max-args", "4000"}
	}},
	// Rule 942200 takes product names such as "Trail running shoes, size
	// 22" for SQL injection at paranoia level 2: excluded for them, as a
	// tuned deployment would.
	{name: "crs-pl2", desc: "OWASP CRS, paranoia level 2, -crs-max-args 4000, rule 942200 excluded for item names", args: func(e *env) []string {
		return []string{"-engine", "crs", "-crs-paranoia-level", "2", "-crs-max-args", "4000", "-crs-rules-after", e.crsExclusions}
	}},
	{name: "both", desc: "Built-in signatures and CRS paranoia level 1, -crs-max-args 4000", args: func(e *env) []string {
		return []string{"-engine", "both", "-crs-max-args", "4000"}
	}},
	{name: "full", desc: "Built-in signatures with rate limit, ban jails, failure limit, requests in progress, bot protection, geo filtering and OpenAPI validation, behind a trusted proxy",
		args: func(e *env) []string {
			return []string{
				"-trusted-proxies", "127.0.0.1",
				"-rate-limit", "1000000/1m",
				"-ban", "1000000/1m", "-ban-jail", "attacks:signature,crs,api=1000000/1m",
				"-failure-limit", "POST /login=1000000/1m",
				"-max-client-requests", "1000",
				"-bot-protection",
				"-geo-db", e.geoDB, "-geo-block", "KP",
				"-openapi", e.openAPI,
			}
		}},
	// Coraza's own net/http middleware with the same CRS, for comparison:
	// see docs/coraza-comparison.md.
	{name: "coraza-pl1", desc: "Coraza's net/http middleware with the OWASP CRS, paranoia level 1, in front of the go-proxy", coraza: 1},
	{name: "coraza-pl2", desc: "Coraza's net/http middleware with the OWASP CRS, paranoia level 2, rule 942200 excluded for item names, in front of the go-proxy", coraza: 2, exclusions: true},
	// ModSecurity v3 with the same CRS, for comparison: see
	// docs/modsecurity-comparison.md. They need Docker and the image.
	{name: "nginx", desc: "nginx in the ModSecurity image with ModSecurity's rule engine off: the cost of proxying alone", modsec: &modsec{engine: "off"}},
	{name: "modsec-pl1", desc: "ModSecurity v3 (nginx) with the OWASP CRS, paranoia level 1", modsec: &modsec{engine: "on", paranoia: 1}},
	{name: "modsec-pl2", desc: "ModSecurity v3 (nginx) with the OWASP CRS, paranoia level 2, rule 942200 excluded for item names", modsec: &modsec{engine: "on", paranoia: 2, exclusion: true}},
	// nginx alone, from the official image, for comparison: see
	// docs/nginx-comparison.md. They need Docker and the image.
	{name: "nginx-alone", desc: "nginx alone (official image, no WAF module), no access log", nginx: &plainNginx{}},
	{name: "nginx-alone-log", desc: "nginx alone with its default access log to a file", nginx: &plainNginx{accessLog: true},
		patterns: []string{"get", "mixed"}},
	{name: "nginx-alone-limits", desc: "nginx alone with limit_req and limit_conn per address (limits above the load), timeouts and a body size limit", nginx: &plainNginx{limits: true},
		patterns: []string{"get", "mixed"}},
	{name: "nginx-alone-tls", desc: "nginx alone, HTTPS (TLS 1.3, ECDSA P-256), no access log", nginx: &plainNginx{tls: true}, tls: true,
		patterns: []string{"get", "get-newconn"}},
	{name: "builtin-tls", desc: "Built-in signatures, HTTPS (TLS 1.3, ECDSA P-256)", tls: true,
		args:     func(e *env) []string { return []string{"-tls-cert", e.cert, "-tls-key", e.key} },
		patterns: []string{"get", "get-newconn"}},
}

// crsExclusions are the exclusions of the crs-pl2, coraza-pl2 and
// modsec-pl2 rulesets.
// Coraza names the arguments json.items.0.name, ModSecurity
// json.items.array_0.name.
const crsExclusions = `SecRuleUpdateTargetById 942200 "!ARGS:/^json\.items\.(?:array_)?[0-9]+\.name$/"
`

// openAPIDoc describes the API of the patterns: requests to it are valid.
const openAPIDoc = `openapi: 3.0.3
info: {title: Shop, version: "1.0"}
servers: [{url: /api}]
paths:
  /search:
    get:
      parameters:
        - {name: q, in: query, required: true, schema: {type: string, maxLength: 200}}
        - {name: category, in: query, schema: {type: string, enum: [sports, outdoor, apparel]}}
        - {name: page, in: query, schema: {type: integer, minimum: 1, maximum: 100}}
        - {name: sort, in: query, schema: {type: string, enum: [price, -rating, newest]}}
        - {name: limit, in: query, schema: {type: integer, minimum: 1, maximum: 100}}
      responses: {"200": {description: OK}}
  /orders:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [customer, items]
              properties:
                customer:
                  type: object
                  required: [id]
                  properties:
                    id: {type: integer}
                    name: {type: string, maxLength: 100}
                    email: {type: string, maxLength: 200}
                    address: {type: string, maxLength: 500}
                currency: {type: string, enum: [JPY, USD, EUR]}
                items:
                  type: array
                  maxItems: 1000
                  items:
                    type: object
                    required: [sku, qty]
                    properties:
                      sku: {type: string, pattern: "^SKU-[0-9]{6}$"}
                      name: {type: string, maxLength: 200}
                      qty: {type: integer, minimum: 1, maximum: 99}
                      price: {type: number, minimum: 0}
                      gift: {type: boolean}
                note: {type: string, maxLength: 1000}
      responses: {"200": {description: OK}}
`
