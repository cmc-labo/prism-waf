package prismwaf

import (
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/cmc-labo/prism-waf/internal/bot"
	"github.com/cmc-labo/prism-waf/internal/geo"
	"github.com/cmc-labo/prism-waf/internal/ratelimit"
)

// Request headers that the middleware sets for the handlers it wraps, as
// the prismwaf command sets them for the backend. Values sent by clients
// are always removed; see "Request headers" in the package documentation.
const (
	// HeaderCountry is the client's country with [GeoOptions], e.g. "JP",
	// or "XX" for a public address that the database does not know. It is
	// absent for private and loopback addresses.
	HeaderCountry = geo.CountryHeader
	// HeaderBotScore is the bot score with [BotOptions], from "0" (nothing
	// suspicious) to "100" (certainly a bot).
	HeaderBotScore = bot.ScoreHeader
	// HeaderBotCategory is the client's category with [BotOptions], e.g.
	// "browser" or "search_engine".
	HeaderBotCategory = bot.CategoryHeader
	// HeaderBotVerified is "true" with [BotOptions] for a bot verified with
	// DNS, such as Googlebot, else "false".
	HeaderBotVerified = bot.VerifiedHeader
)

// GeoOptions configures geo filtering, as the -geo-* flags of the
// prismwaf command do. See docs/geo-filtering.md.
type GeoOptions struct {
	// DB is the path of a country database in the MaxMind DB format,
	// e.g. GeoLite2-Country.mmdb or DB-IP's IP to Country Lite. It is
	// required. The file is read once by [New]; create a new WAF to load
	// a newer database.
	DB string
	// Allow lets only clients from these countries through, as ISO codes,
	// e.g. "JP", "US"; "XX" stands for addresses the database does not
	// know. Others get 403 Forbidden.
	Allow []string
	// Block rejects clients from these countries. At most one of Allow
	// and Block may be set; with neither, countries are only looked up
	// and passed on in HeaderCountry.
	Block []string
	// Exempt are IP addresses or CIDR prefixes of clients that are never
	// blocked by country, e.g. partners abroad.
	Exempt []string
}

// BotOptions configures bot protection, as the -bot-* flags of the
// prismwaf command do. The zero value scores every request, challenges
// clients from a score of 50 with a proof-of-work page, verifies search
// engine bots with DNS and blocks nothing outright. See
// docs/bot-protection.md.
type BotOptions struct {
	// ChallengeScore is the score from 1 to 100 from which clients must
	// solve a challenge. Zero means 50.
	ChallengeScore int
	// BlockScore is the score from which requests are rejected with 403
	// without a challenge. Zero disables blocking.
	BlockScore int
	// Difficulty is the number of leading zero bits of the challenge's
	// SHA-256 hash, 1 to 30; each bit doubles the work of the browser.
	// Zero means 18.
	Difficulty int
	// ClearanceTTL is how long a solved challenge lets a client through,
	// at least a minute. Zero means 24 hours.
	ClearanceTTL time.Duration
	// Secret signs challenges and clearance cookies, at least 32 bytes.
	// Programs that share clients, e.g. instances behind a load balancer,
	// must share it. Nil generates a random key, which invalidates the
	// cookies when the program restarts.
	Secret []byte
	// Paths restricts the protection to these paths, e.g. "/search" or
	// "/articles/*". Empty protects all paths.
	Paths []string
	// ExemptPaths are never challenged, in addition to /robots.txt,
	// /favicon.ico and /.well-known/*.
	ExemptPaths []string
	// Exempt are IP addresses or CIDR prefixes of clients that are never
	// challenged or blocked, e.g. monitoring.
	Exempt []string
	// DisableVerify turns off the DNS check of clients that claim to be a
	// search engine bot, such as Googlebot. They are then scored like
	// other clients, and never marked as verified.
	DisableVerify bool
	// AllowCategories are let through without a challenge, e.g. "social"
	// for link previews. BlockCategories are rejected, e.g. "ai_crawler".
	AllowCategories, BlockCategories []string
}

// newGeo returns the country filter of opts, or nil without geo options.
func newGeo(opts *GeoOptions, logger *slog.Logger) (*geo.Filter, error) {
	if opts == nil {
		return nil, nil
	}
	if opts.DB == "" {
		return nil, fmt.Errorf("prismwaf: GeoOptions.DB is required")
	}
	allow, err := geo.ParseCountries(strings.Join(opts.Allow, ","))
	if err != nil {
		return nil, fmt.Errorf("prismwaf: invalid GeoOptions.Allow: %w", err)
	}
	block, err := geo.ParseCountries(strings.Join(opts.Block, ","))
	if err != nil {
		return nil, fmt.Errorf("prismwaf: invalid GeoOptions.Block: %w", err)
	}
	exempt, err := ratelimit.ParsePrefixes(strings.Join(opts.Exempt, ","))
	if err != nil {
		return nil, fmt.Errorf("prismwaf: invalid GeoOptions.Exempt: %w", err)
	}
	db, err := geo.OpenDB(opts.DB, logger)
	if err != nil {
		return nil, fmt.Errorf("prismwaf: %w", err)
	}
	f, err := geo.New(geo.Config{DB: db, Allow: allow, Block: block, Exempt: exempt})
	if err != nil {
		return nil, fmt.Errorf("prismwaf: %w", err)
	}
	return f, nil
}

// newBot returns the bot guard of opts, or nil without bot options.
func newBot(opts *BotOptions, logger *slog.Logger) (*bot.Guard, error) {
	if opts == nil {
		return nil, nil
	}
	exempt, err := ratelimit.ParsePrefixes(strings.Join(opts.Exempt, ","))
	if err != nil {
		return nil, fmt.Errorf("prismwaf: invalid BotOptions.Exempt: %w", err)
	}
	allow, err := bot.ParseCategories(strings.Join(opts.AllowCategories, ","))
	if err != nil {
		return nil, fmt.Errorf("prismwaf: invalid BotOptions.AllowCategories: %w", err)
	}
	block, err := bot.ParseCategories(strings.Join(opts.BlockCategories, ","))
	if err != nil {
		return nil, fmt.Errorf("prismwaf: invalid BotOptions.BlockCategories: %w", err)
	}
	g, err := bot.New(bot.Config{
		ChallengeScore:  opts.ChallengeScore,
		BlockScore:      opts.BlockScore,
		Difficulty:      opts.Difficulty,
		ClearanceTTL:    opts.ClearanceTTL,
		Secret:          opts.Secret,
		Paths:           opts.Paths,
		ExemptPaths:     opts.ExemptPaths,
		Exempt:          exempt,
		VerifyBots:      !opts.DisableVerify,
		AllowCategories: allow,
		BlockCategories: block,
		Logger:          logger,
	})
	if err != nil {
		return nil, fmt.Errorf("prismwaf: %w", err)
	}
	return g, nil
}
