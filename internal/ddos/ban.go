package ddos

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cmc-labo/prism-waf/internal/audit"
	"github.com/cmc-labo/prism-waf/internal/ratelimit"
)

// BanReasons are the reasons of audit events for rejected requests, which
// jails count.
var BanReasons = []string{
	"signature", "crs", "api", "bot", "geo",
	"rate_limit", "failure_limit", "enumeration", "concurrency",
	"body_too_large", "unsupported_encoding", "invalid_encoding", "slow_request",
}

// Names of the jails that are not configured as such.
const (
	// DefaultJail is the jail of -ban, which counts every rejection.
	DefaultJail = "default"
	// ManualJail holds the bans added with Ban, e.g. by an operator.
	ManualJail = "manual"
)

// maxBanDuration bounds bans, so that times do not overflow.
const maxBanDuration = 10 * 365 * 24 * time.Hour

// A Jail bans the clients that are rejected Limit times per Window for one
// of Reasons, like a fail2ban jail with its filter (Reasons), maxretry
// (Limit), findtime (Window) and bantime (Duration).
type Jail struct {
	// Name identifies the jail in the audit log and the ban list.
	Name string
	// Reasons are the audit event reasons that count, from BanReasons;
	// none means every rejection.
	Reasons []string
	// Limit and Window work like a rate limit.
	Limit  int
	Window time.Duration
	// Duration is how long a client is banned, or the first time with
	// BanConfig.MaxDuration.
	Duration time.Duration
}

var jailName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ParseJail parses a jail as "NAME[:REASON,...]=N/WINDOW[ for DURATION]",
// e.g. "attacks:signature,crs=5/10m for 1h". Without reasons, every
// rejection counts; without a duration, the jail bans for
// defaultDuration.
func ParseJail(s string, defaultDuration time.Duration) (Jail, error) {
	head, rest, ok := strings.Cut(strings.TrimSpace(s), "=")
	if !ok {
		return Jail{}, fmt.Errorf(`jail %q: want NAME[:REASON,...]=N/WINDOW[ for DURATION], e.g. "attacks:signature,crs=5/10m for 1h"`, s)
	}
	name, reasons, hasReasons := strings.Cut(head, ":")
	j := Jail{Name: strings.ToLower(strings.TrimSpace(name)), Duration: defaultDuration}
	if hasReasons {
		for _, r := range strings.Split(reasons, ",") {
			r = strings.ToLower(strings.TrimSpace(r))
			if !slices.Contains(BanReasons, r) {
				return Jail{}, fmt.Errorf("jail %q: unknown reason %q; reasons are %s", s, r, strings.Join(BanReasons, ", "))
			}
			if !slices.Contains(j.Reasons, r) {
				j.Reasons = append(j.Reasons, r)
			}
		}
		slices.Sort(j.Reasons)
	}
	rate, duration, hasDuration := strings.Cut(strings.TrimSpace(rest), " for ")
	var err error
	if j.Limit, j.Window, err = ratelimit.ParseRate(strings.TrimSpace(rate)); err != nil {
		return Jail{}, fmt.Errorf("jail %q: %w", s, err)
	}
	if hasDuration {
		if j.Duration, err = time.ParseDuration(strings.TrimSpace(duration)); err != nil {
			return Jail{}, fmt.Errorf("jail %q: invalid duration: %w", s, err)
		}
	}
	if err := j.validate(); err != nil {
		return Jail{}, fmt.Errorf("jail %q: %w", s, err)
	}
	return j, nil
}

func (j Jail) validate() error {
	switch {
	case !jailName.MatchString(j.Name):
		return fmt.Errorf("invalid name %q: use up to 32 lowercase letters, digits, - and _", j.Name)
	case j.Name == ManualJail:
		return fmt.Errorf("the name %q is reserved for bans added by hand", ManualJail)
	case j.Duration <= 0 || j.Duration > maxBanDuration:
		return errors.New("the ban duration must be positive and at most 10 years")
	}
	return nil
}

// Rule returns the rule of the jail, e.g. "5/10m for 1h".
func (j Jail) Rule() string {
	return ratelimit.Rule{Limit: j.Limit, Window: j.Window}.String() + " for " + formatDuration(j.Duration)
}

// String returns the jail as ParseJail parses it.
func (j Jail) String() string {
	s := j.Name
	if len(j.Reasons) > 0 {
		s += ":" + strings.Join(j.Reasons, ",")
	}
	return s + "=" + j.Rule()
}

// counts reports whether the jail counts rejections for reason.
func (j Jail) counts(reason string) bool {
	return len(j.Reasons) == 0 || slices.Contains(j.Reasons, reason)
}

// BanConfig configures Bans.
type BanConfig struct {
	// Jails count the rejected requests of each client. A client that a
	// jail finds rejected too often is banned: all its requests are
	// rejected, whatever the jail counts.
	Jails []Jail
	// MaxDuration, if positive, bans repeat offenders for longer, like
	// fail2ban's bantime.increment: each ban of a client doubles the
	// duration of its previous one, up to MaxDuration. A client's bans are
	// forgotten MaxDuration after its last one ended.
	MaxDuration time.Duration
	// Exempt clients are never banned.
	Exempt []netip.Prefix
	// MaxClients limits the clients tracked at once, like the rate
	// limits. Zero means ratelimit.DefaultMaxClients.
	MaxClients int
	// Logger is the operational log. Nil uses slog.Default().
	Logger *slog.Logger
}

// Bans counts the rejected requests of each client and bans clients that
// are rejected too often. It is safe for concurrent use.
type Bans struct {
	cfg   BanConfig
	jails []jail
	now   func() time.Time // for tests

	mu     sync.Mutex
	banned map[netip.Prefix]*ban
	// offences are the bans of each client, with MaxDuration.
	offences map[netip.Prefix]*offence
	max      int
	// lastSweep is when expired bans were last removed.
	lastSweep time.Time
	// changes counts the changes of the ban list, for saving it.
	changes uint64
	full    throttle
	logger  *slog.Logger
}

type jail struct {
	Jail
	strikes *ratelimit.Limiter
}

type ban struct {
	since, until time.Time
	eventID      string
	jail         string
	// count is the number of bans of the client in a row, with
	// MaxDuration; otherwise 1.
	count int
}

type offence struct {
	count int
	// until is the end of the client's last ban.
	until time.Time
}

// NewBans returns Bans.
func NewBans(cfg BanConfig) (*Bans, error) {
	if len(cfg.Jails) == 0 {
		return nil, errors.New("ddos: no jails")
	}
	if cfg.MaxClients < 0 {
		return nil, errors.New("ddos: the maximum number of clients must not be negative")
	}
	if cfg.MaxDuration < 0 || cfg.MaxDuration > maxBanDuration {
		return nil, errors.New("ddos: the maximum ban duration must not be negative or over 10 years")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	b := &Bans{cfg: cfg, now: time.Now, banned: map[netip.Prefix]*ban{}, offences: map[netip.Prefix]*offence{},
		max: cfg.MaxClients, logger: cfg.Logger}
	if b.max == 0 {
		b.max = ratelimit.DefaultMaxClients
	}
	for _, j := range cfg.Jails {
		if err := j.validate(); err != nil {
			return nil, fmt.Errorf("ddos: jail %q: %w", j.Name, err)
		}
		if slices.ContainsFunc(b.jails, func(o jail) bool { return o.Name == j.Name }) {
			return nil, fmt.Errorf("ddos: two jails are named %q", j.Name)
		}
		if cfg.MaxDuration > 0 && j.Duration > cfg.MaxDuration {
			return nil, fmt.Errorf("ddos: jail %q bans for %s, longer than the maximum ban duration %s",
				j.Name, formatDuration(j.Duration), formatDuration(cfg.MaxDuration))
		}
		strikes, err := ratelimit.New(ratelimit.Config{
			Rules:      []ratelimit.Rule{{Limit: j.Limit, Window: j.Window}},
			Exempt:     cfg.Exempt,
			MaxClients: cfg.MaxClients,
			Logger:     cfg.Logger,
		})
		if err != nil {
			return nil, fmt.Errorf("ddos: jail %q: %w", j.Name, err)
		}
		b.jails = append(b.jails, jail{Jail: j, strikes: strikes})
	}
	return b, nil
}

// Jails returns the jails.
func (b *Bans) Jails() []Jail {
	js := make([]Jail, len(b.jails))
	for i, j := range b.jails {
		js[i] = j.Jail
	}
	return js
}

// Rule returns the jails for the log, e.g. "100/1m for 10m" for the
// DefaultJail alone, like -ban, or
// "default=100/1m for 10m, attacks:crs,signature=5/10m for 1h".
func (b *Bans) Rule() string {
	if len(b.jails) == 1 && b.jails[0].Name == DefaultJail {
		return b.jails[0].Rule()
	}
	s := make([]string, len(b.jails))
	for i, j := range b.jails {
		s[i] = j.String()
	}
	return strings.Join(s, ", ")
}

func formatDuration(d time.Duration) string {
	// The window of a rule has the same format.
	s := ratelimit.Rule{Limit: 1, Window: d}.String()
	return s[len("1/"):]
}

// BanDecision describes the ban of a client.
type BanDecision struct {
	// Banned reports whether the client is banned.
	Banned bool
	// Client is the address or, for IPv6, the /64 network that is banned.
	Client netip.Prefix
	// Jail is the name of the jail that banned the client, and Rule its
	// rule, e.g. "5/10m for 1h".
	Jail, Rule string
	// Duration is how long the ban lasts in all, and Count the number of
	// bans of the client in a row (1 without BanConfig.MaxDuration).
	Duration time.Duration
	Count    int
	// RetryAfter is the time until the ban ends.
	RetryAfter time.Duration
	// EventID identifies the audit event of the ban, which the requests
	// rejected during the ban share.
	EventID string
	// First reports whether the ban starts with this decision, which
	// should be logged.
	First bool
}

func (b *Bans) decision(key netip.Prefix, bn *ban, now time.Time) BanDecision {
	d := BanDecision{Banned: true, Client: key, Jail: bn.jail, Duration: bn.until.Sub(bn.since), Count: bn.count,
		RetryAfter: bn.until.Sub(now), EventID: bn.eventID}
	if j := b.jail(bn.jail); j != nil {
		d.Rule = j.Rule()
	}
	return d
}

func (b *Bans) jail(name string) *jail {
	for i := range b.jails {
		if b.jails[i].Name == name {
			return &b.jails[i]
		}
	}
	return nil
}

// Check reports whether a client is banned.
func (b *Bans) Check(clientIP string) BanDecision {
	key, ok := clientKey(clientIP)
	if !ok {
		return BanDecision{}
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	bn := b.banned[key]
	if bn == nil || !now.Before(bn.until) {
		return BanDecision{}
	}
	return b.decision(key, bn, now)
}

func (b *Bans) bannedKey(key netip.Prefix) bool {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	bn := b.banned[key]
	return bn != nil && now.Before(bn.until)
}

// Strike counts a request of a client rejected for reason (an audit event
// reason) in the jails that count it, and bans the client if one of them
// has counted too many, for the longest duration of those. The decision
// is First if the ban starts.
func (b *Bans) Strike(r *http.Request, clientIP, reason string) BanDecision {
	key, ok := clientKey(clientIP)
	if !ok {
		return BanDecision{}
	}
	// Requests that were in progress when the ban started do not count.
	if d := b.Check(clientIP); d.Banned {
		return d
	}
	var tripped *jail
	for i := range b.jails {
		j := &b.jails[i]
		if !j.counts(reason) {
			continue
		}
		// Exempt clients are not counted.
		j.strikes.Count(r, clientIP)
		// The jail that bans for longest wins.
		if !j.strikes.Check(r, clientIP).Allowed && (tripped == nil || j.Duration > tripped.Duration) {
			tripped = j
		}
	}
	if tripped == nil {
		return BanDecision{}
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if bn := b.banned[key]; bn != nil && now.Before(bn.until) {
		// Banned by a concurrent request.
		return b.decision(key, bn, now)
	}
	// A full list is swept at most once a second: sweeping it for every
	// strike would cost much CPU under a lock during an attack.
	if now.Sub(b.lastSweep) >= time.Minute || len(b.banned) >= b.max && now.Sub(b.lastSweep) >= time.Second {
		b.sweep(now)
	}
	if len(b.banned) >= b.max {
		// Keep the bans that exist: under a distributed attack, the new
		// clients are only rate limited.
		if ok, _ := b.full.allow(now); ok {
			b.logger.Warn("ban list is full; not banning more clients", "max", b.max,
				"hint", "raise -rate-limit-max-clients if this happens without an attack")
		}
		return BanDecision{}
	}
	bn := b.add(key, tripped.Name, tripped.Duration, now)
	// Like fail2ban, the ban starts the count over: after a ban shorter
	// than a window, one more rejection must not ban again.
	for _, j := range b.jails {
		j.strikes.Forget(key)
	}
	d := b.decision(key, bn, now)
	d.First = true
	return d
}

// add bans a client, for longer if it is a repeat offender. b.mu must be
// held.
func (b *Bans) add(key netip.Prefix, jailName string, duration time.Duration, now time.Time) *ban {
	count := 1
	if b.cfg.MaxDuration > 0 {
		o := b.offences[key]
		if o != nil && now.Before(o.until.Add(b.cfg.MaxDuration)) {
			count = o.count + 1
			for range o.count {
				if duration >= b.cfg.MaxDuration/2 {
					duration = b.cfg.MaxDuration
					break
				}
				duration *= 2
			}
		}
		if o == nil {
			if len(b.offences) >= b.max {
				b.sweep(now)
			}
			if len(b.offences) < b.max {
				o = &offence{}
				b.offences[key] = o
			}
		}
		if o != nil {
			o.count, o.until = count, now.Add(duration)
		}
	}
	bn := &ban{since: now, until: now.Add(duration), eventID: audit.NewID(), jail: jailName, count: count}
	b.banned[key] = bn
	b.changes++
	return bn
}

// sweep removes the bans that have ended and the offences that are
// forgotten.
func (b *Bans) sweep(now time.Time) {
	b.lastSweep = now
	for k, bn := range b.banned {
		if !now.Before(bn.until) {
			delete(b.banned, k)
		}
	}
	for k, o := range b.offences {
		if !now.Before(o.until.Add(b.cfg.MaxDuration)) {
			delete(b.offences, k)
		}
	}
}

// Len returns the number of banned clients, including expired bans that
// have not been removed yet.
func (b *Bans) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.banned)
}

// ParseClient parses a client as Bans counts it: an IP address, of which
// the /64 network for IPv6, or such a network as BanInfo.Client prints it,
// e.g. "192.0.2.1/32" or "2001:db8::/64".
func ParseClient(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		key := addrKey(p.Addr())
		if p != key {
			return netip.Prefix{}, fmt.Errorf("client %q: use an IP address, or a /32 for IPv4 and a /64 for IPv6", s)
		}
		return key, nil
	}
	if key, ok := clientKey(s); ok {
		return key, nil
	}
	return netip.Prefix{}, fmt.Errorf("client %q: not an IP address, e.g. 192.0.2.1 or 2001:db8::1 (its /64 is banned)", s)
}

// BanInfo describes a ban in the ban list.
type BanInfo struct {
	Client     string    `json:"client"`
	Jail       string    `json:"jail"`
	Since      time.Time `json:"since"`
	Until      time.Time `json:"until"`
	RetryAfter int       `json:"retry_after"`
	// Count is the number of bans of the client in a row.
	Count   int    `json:"count"`
	EventID string `json:"event_id,omitempty"`
}

// List returns the bans in effect, the ones that end first first.
func (b *Bans) List() []BanInfo {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	list := []BanInfo{}
	for k, bn := range b.banned {
		if now.Before(bn.until) {
			list = append(list, BanInfo{Client: k.String(), Jail: bn.jail, Since: bn.since, Until: bn.until,
				RetryAfter: int((bn.until.Sub(now) + time.Second - 1) / time.Second), Count: bn.count, EventID: bn.eventID})
		}
	}
	slices.SortFunc(list, func(a, c BanInfo) int {
		return cmpOr(a.Until.Compare(c.Until), strings.Compare(a.Client, c.Client))
	})
	return list
}

func cmpOr(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

// Ban bans a client by hand for duration, in the ManualJail, replacing a
// ban that it has. Exempt clients cannot be banned. It does not count
// towards the bans of repeat offenders.
func (b *Bans) Ban(client netip.Prefix, duration time.Duration) (BanInfo, error) {
	if duration <= 0 || duration > maxBanDuration {
		return BanInfo{}, errors.New("the ban duration must be positive and at most 10 years")
	}
	if b.exempt(client) {
		return BanInfo{}, fmt.Errorf("client %s is exempt from bans (-rate-limit-exempt)", client)
	}
	now := b.now()
	b.mu.Lock()
	bn := &ban{since: now, until: now.Add(duration), eventID: audit.NewID(), jail: ManualJail, count: 1}
	b.banned[client] = bn
	b.changes++
	b.mu.Unlock()
	b.logger.Info("client banned by hand", "client", client.String(), "duration", formatDuration(duration), "event_id", bn.eventID)
	return BanInfo{Client: client.String(), Jail: ManualJail, Since: bn.since, Until: bn.until,
		RetryAfter: int(duration / time.Second), Count: 1, EventID: bn.eventID}, nil
}

// Unban ends the ban of a client, and forgets its rejections and earlier
// bans, so that it starts over. It reports whether the client was banned.
func (b *Bans) Unban(client netip.Prefix) bool {
	now := b.now()
	b.mu.Lock()
	bn := b.banned[client]
	was := bn != nil && now.Before(bn.until)
	delete(b.banned, client)
	delete(b.offences, client)
	b.changes++
	b.mu.Unlock()
	for _, j := range b.jails {
		j.strikes.Forget(client)
	}
	if was {
		b.logger.Info("client unbanned by hand", "client", client.String(), "jail", bn.jail)
	}
	return was
}

// Changes returns a number that changes whenever the ban list does.
func (b *Bans) Changes() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.changes
}
