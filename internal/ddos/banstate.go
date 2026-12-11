package ddos

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// banState is the file format of SaveFile.
type banState struct {
	Version  int            `json:"version"`
	Bans     []savedBan     `json:"bans"`
	Offences []savedOffence `json:"offences,omitempty"`
}

type savedBan struct {
	Client  string    `json:"client"`
	Jail    string    `json:"jail"`
	Since   time.Time `json:"since"`
	Until   time.Time `json:"until"`
	Count   int       `json:"count"`
	EventID string    `json:"event_id"`
}

type savedOffence struct {
	Client string    `json:"client"`
	Count  int       `json:"count"`
	Until  time.Time `json:"until"`
}

const banStateVersion = 1

// Save writes the bans in effect, and the offences that are remembered,
// as JSON.
func (b *Bans) Save(w io.Writer) error {
	now := b.now()
	st := banState{Version: banStateVersion, Bans: []savedBan{}}
	b.mu.Lock()
	for k, bn := range b.banned {
		if now.Before(bn.until) {
			st.Bans = append(st.Bans, savedBan{Client: k.String(), Jail: bn.jail, Since: bn.since, Until: bn.until, Count: bn.count, EventID: bn.eventID})
		}
	}
	for k, o := range b.offences {
		if now.Before(o.until.Add(b.cfg.MaxDuration)) {
			st.Offences = append(st.Offences, savedOffence{Client: k.String(), Count: o.count, Until: o.until})
		}
	}
	b.mu.Unlock()
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(st)
}

// Load adds the bans and offences written by Save that have not ended,
// except those of exempt clients, and returns the number of bans added.
// Offences are only loaded with BanConfig.MaxDuration.
func (b *Bans) Load(r io.Reader) (int, error) {
	var st banState
	if err := json.NewDecoder(r).Decode(&st); err != nil {
		return 0, fmt.Errorf("invalid ban list: %w", err)
	}
	if st.Version != banStateVersion {
		return 0, fmt.Errorf("unsupported ban list version %d", st.Version)
	}
	now := b.now()
	n := 0
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range st.Bans {
		key, err := ParseClient(s.Client)
		if err != nil || !now.Before(s.Until) || b.exempt(key) || len(b.banned) >= b.max && s.Jail != ManualJail {
			continue
		}
		b.banned[key] = &ban{since: s.Since, until: s.Until, eventID: s.EventID, jail: s.Jail, count: max(1, s.Count)}
		n++
	}
	if b.cfg.MaxDuration > 0 {
		for _, s := range st.Offences {
			key, err := ParseClient(s.Client)
			if err != nil || !now.Before(s.Until.Add(b.cfg.MaxDuration)) || b.exempt(key) || len(b.offences) >= b.max {
				continue
			}
			b.offences[key] = &offence{count: max(1, s.Count), until: s.Until}
		}
	}
	return n, nil
}

func (b *Bans) exempt(key netip.Prefix) bool {
	for _, p := range b.cfg.Exempt {
		if p.Overlaps(key) {
			return true
		}
	}
	return false
}

// SaveFile saves the ban list to a file, replacing it atomically.
func (b *Bans) SaveFile(path string) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := b.Save(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// LoadFile loads the ban list saved by SaveFile, if the file exists.
func (b *Bans) LoadFile(path string) (int, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n, err := b.Load(f)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	return n, nil
}

// RunSaver saves the ban list to path every interval if it changed, until
// ctx is done. Save it once more when nothing can ban anymore.
func (b *Bans) RunSaver(ctx context.Context, path string, interval time.Duration) {
	saved := b.Changes()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if c := b.Changes(); c != saved {
			if err := b.SaveFile(path); err != nil {
				b.logger.Error("failed to save the ban list", "file", path, "error", err)
				continue
			}
			saved = c
		}
	}
}

// AdminHandler serves the administration of the bans, on a listener of
// its own that clients cannot reach, like fail2ban-client:
//
//   - GET /bans: the jails and the bans in effect, as JSON.
//   - POST /bans?client=IP&duration=DURATION: bans a client by hand,
//     e.g. duration=24h.
//   - DELETE /bans?client=IP: ends the ban of a client and forgets its
//     rejections.
func (b *Bans) AdminHandler() http.Handler {
	type jailInfo struct {
		Name    string   `json:"name"`
		Reasons []string `json:"reasons"`
		Rule    string   `json:"rule"`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /bans", func(w http.ResponseWriter, r *http.Request) {
		jails := []jailInfo{}
		for _, j := range b.Jails() {
			reasons := j.Reasons
			if len(reasons) == 0 {
				reasons = []string{"*"}
			}
			jails = append(jails, jailInfo{Name: j.Name, Reasons: reasons, Rule: j.Rule()})
		}
		var max string
		if b.cfg.MaxDuration > 0 {
			max = formatDuration(b.cfg.MaxDuration)
		}
		writeJSON(w, http.StatusOK, struct {
			Jails       []jailInfo `json:"jails"`
			MaxDuration string     `json:"max_duration,omitempty"`
			Bans        []BanInfo  `json:"bans"`
		}{jails, max, b.List()})
	})
	client := func(w http.ResponseWriter, r *http.Request) (netip.Prefix, bool) {
		key, err := ParseClient(r.URL.Query().Get("client"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return netip.Prefix{}, false
		}
		return key, true
	}
	mux.HandleFunc("POST /bans", func(w http.ResponseWriter, r *http.Request) {
		key, ok := client(w, r)
		if !ok {
			return
		}
		d, err := time.ParseDuration(r.URL.Query().Get("duration"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "duration must be a duration, e.g. 30m or 24h"})
			return
		}
		info, err := b.Ban(key, d)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, info)
	})
	mux.HandleFunc("DELETE /bans", func(w http.ResponseWriter, r *http.Request) {
		key, ok := client(w, r)
		if !ok {
			return
		}
		if !b.Unban(key) {
			writeJSON(w, http.StatusNotFound, map[string]any{"client": key.String(), "unbanned": false})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"client": key.String(), "unbanned": true})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
