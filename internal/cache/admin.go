package cache

import (
	"encoding/json"
	"net/http"
)

// AdminHandler serves the administration of the cache, on a listener of
// its own that clients cannot reach:
//
//   - GET /cache/stats: the Stats as JSON.
//   - POST /cache/purge?path=PATTERN[&host=HOST]: removes the responses
//     whose path matches PATTERN, a path or a prefix ending in "*" ("/*"
//     is everything), of HOST or of all hosts, and answers
//     {"purged": N}.
func (c *Cache) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /cache/stats", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, c.Stats())
	})
	mux.HandleFunc("POST /cache/purge", func(w http.ResponseWriter, r *http.Request) {
		pattern := r.URL.Query().Get("path")
		if len(pattern) == 0 || pattern[0] != '/' {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": `path must be a path or a prefix ending in "*", e.g. /static/* or /* for everything`})
			return
		}
		host := r.URL.Query().Get("host")
		n := c.Purge(host, pattern)
		c.logger.Info("cache purged", "path", pattern, "host", host, "purged", n)
		writeJSON(w, http.StatusOK, map[string]int{"purged": n})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
