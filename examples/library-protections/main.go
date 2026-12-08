// Command library-protections is a small web application that embeds
// PrismWAF with geo filtering and bot protection, and uses the country and
// the bot score in its handlers. See docs/library-geo-bot.md.
//
// Everything is configured with environment variables:
//
//	GEOIP_DB         country database (.mmdb); without it, no geo filtering
//	GEO_ALLOW        countries to allow, e.g. "JP,US"   (or GEO_BLOCK)
//	GEO_BLOCK        countries to block, e.g. "KP"
//	BOT_SECRET_FILE  key of 32+ bytes for challenges and cookies; without
//	                 it, a random key per process
//	TRUSTED_PROXIES  load balancers that set X-Forwarded-For, e.g. "10.0.0.0/8"
//	WAF_MODE         "detect" to only log; "" or "block" to enforce
//	LISTEN           address to listen on; default ":8080"
//
// For example:
//
//	openssl rand -base64 32 > bot.key
//	GEOIP_DB=GeoLite2-Country.mmdb BOT_SECRET_FILE=bot.key go run ./examples/library-protections
//	curl http://localhost:8080/                  # 403: a challenge page; open it in a browser instead
//	curl http://localhost:8080/api/status        # 200: /api/ is not challenged
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cmc-labo/prism-waf/prismwaf"
)

func main() {
	h, err := newHandler(os.Getenv, os.Stdout)
	if err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Println("listening on", addr)
	log.Fatal(srv.ListenAndServe())
}

// newHandler returns the application wrapped by PrismWAF, configured by
// getenv, with the audit log written to audit.
func newHandler(getenv func(string) string, audit io.Writer) (http.Handler, error) {
	opts := prismwaf.Options{
		Mode:           prismwaf.Mode(getenv("WAF_MODE")),
		TrustedProxies: list(getenv("TRUSTED_PROXIES")),
		RateLimit:      "300/1m",
		AuditLog:       audit,
		Bot: &prismwaf.BotOptions{
			// Programs call the API: never challenge them, they cannot
			// solve it. Exempt paths are not blocked by category either;
			// rate limits, geo filtering and inspection still apply.
			ExemptPaths:     []string{"/api/*"},
			BlockCategories: []string{"ai_crawler"},
		},
	}
	if path := getenv("BOT_SECRET_FILE"); path != "" {
		key, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		opts.Bot.Secret = []byte(strings.TrimSpace(string(key)))
	} else {
		log.Println("BOT_SECRET_FILE not set: users solve the challenge again after a restart")
	}
	if db := getenv("GEOIP_DB"); db != "" {
		opts.Geo = &prismwaf.GeoOptions{
			DB:    db,
			Allow: list(getenv("GEO_ALLOW")),
			Block: list(getenv("GEO_BLOCK")),
		}
	} else if getenv("GEO_ALLOW") != "" || getenv("GEO_BLOCK") != "" {
		return nil, errors.New("GEO_ALLOW and GEO_BLOCK require GEOIP_DB")
	}
	waf, err := prismwaf.New(opts)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", home)
	mux.HandleFunc("POST /signup", signup)
	mux.HandleFunc("GET /api/status", status)
	// Wrap the whole mux: the challenge page posts its solution to
	// /.prismwaf/challenge, which the middleware answers.
	return waf.Middleware(mux), nil
}

// client is what PrismWAF found out about a request.
type client struct {
	Country  string // "JP"; "XX" if unknown; "" for private addresses or without GEOIP_DB
	Score    int    // 0 (nothing suspicious) to 100 (certainly a bot)
	Category string // "browser", "search_engine", ...
	Verified bool   // a search engine bot verified with DNS
}

// clientOf reads the headers that the middleware set. Clients cannot set
// them: the middleware removes them from every request first.
func clientOf(r *http.Request) client {
	score, _ := strconv.Atoi(r.Header.Get(prismwaf.HeaderBotScore))
	return client{
		Country:  r.Header.Get(prismwaf.HeaderCountry),
		Score:    score,
		Category: r.Header.Get(prismwaf.HeaderBotCategory),
		Verified: r.Header.Get(prismwaf.HeaderBotVerified) == "true",
	}
}

func home(w http.ResponseWriter, r *http.Request) {
	c := clientOf(r)
	// The response depends on the country: caches must keep one per
	// country.
	w.Header().Set("Vary", prismwaf.HeaderCountry)
	greeting := "Hello"
	if c.Country == "JP" {
		greeting = "こんにちは"
	}
	fmt.Fprintf(w, "%s! country=%q score=%d category=%s verified=%t\n", greeting, c.Country, c.Score, c.Category, c.Verified)
}

// signup asks clients that look a little automated for more, instead of
// challenging everyone.
func signup(w http.ResponseWriter, r *http.Request) {
	if c := clientOf(r); c.Score >= 30 {
		http.Error(w, "Please confirm your e-mail address to sign up.", http.StatusAccepted)
		return
	}
	fmt.Fprintln(w, "Welcome!")
}

func status(w http.ResponseWriter, r *http.Request) {
	c := clientOf(r)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "country": c.Country, "bot_category": c.Category})
}

// list splits a comma-separated list; empty gives nil.
func list(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
