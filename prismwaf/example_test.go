package prismwaf_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/cmc-labo/prism-waf/prismwaf"
)

func Example() {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "results for", r.URL.Query().Get("q"))
	})

	w, err := prismwaf.New(prismwaf.Options{
		RateLimitPaths: []string{"POST /login=5/1m"},
		AuditLog:       io.Discard, // os.Stdout by default
	})
	if err != nil {
		log.Fatal(err)
	}
	srv := httptest.NewServer(w.Middleware(mux)) // or http.ListenAndServe(":8080", w.Middleware(mux))
	defer srv.Close()

	for _, q := range []string{"shoes", "1'+OR+'1'='1"} {
		res, err := http.Get(srv.URL + "/search?q=" + q)
		if err != nil {
			log.Fatal(err)
		}
		res.Body.Close()
		fmt.Println(q, res.StatusCode)
	}
	// Output:
	// shoes 200
	// 1'+OR+'1'='1 403
}

// Requests to a path over its rate limit get 429 Too Many Requests.
func Example_rateLimit() {
	login := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "wrong password", http.StatusUnauthorized)
	})

	w, err := prismwaf.New(prismwaf.Options{
		RateLimitPaths: []string{"POST /login=2/1m"},
		AuditLog:       io.Discard,
	})
	if err != nil {
		log.Fatal(err)
	}
	h := w.Middleware(login)

	for range 3 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/login", nil))
		fmt.Println(rec.Code)
	}
	// Output:
	// 401
	// 401
	// 429
}

// In ModeDetect, attacks are only recorded in the audit log and passed on.
func Example_detectMode() {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})

	var auditLog bytes.Buffer
	w, err := prismwaf.New(prismwaf.Options{
		Mode:     prismwaf.ModeDetect,
		AuditLog: &auditLog,
	})
	if err != nil {
		log.Fatal(err)
	}

	rec := httptest.NewRecorder()
	w.Middleware(app).ServeHTTP(rec, httptest.NewRequest("GET", "/search?q=1'+OR+'1'='1", nil))

	var event struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(auditLog.Bytes(), &event); err != nil {
		log.Fatal(err)
	}
	fmt.Println(rec.Code, rec.Body.String())
	fmt.Println(event.Action, event.Reason)
	// Output:
	// 200 ok
	// detect signature
}

// New reports invalid options.
func ExampleNew() {
	_, err := prismwaf.New(prismwaf.Options{RateLimit: "lots"})
	fmt.Println(err != nil)
	// Output:
	// true
}

// Handlers that should not be inspected, such as health checks, can be
// registered outside of the middleware.
func ExampleWAF_Middleware() {
	app := http.NewServeMux()
	app.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "app")
	})

	w, err := prismwaf.New(prismwaf.Options{
		RateLimit: "300/1m",
		// The load balancer in front of the program sets X-Forwarded-For.
		TrustedProxies: []string{"10.0.0.0/8"},
	})
	if err != nil {
		log.Fatal(err)
	}

	root := http.NewServeMux()
	root.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})
	root.Handle("/", w.Middleware(app))

	log.Fatal(http.ListenAndServe(":8080", root))
}

// Behind a load balancer, list it in TrustedProxies, so that each client
// is rate limited by the address in X-Forwarded-For instead of all of them
// together by the address of the load balancer.
func Example_trustedProxies() {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})

	w, err := prismwaf.New(prismwaf.Options{
		RateLimit:      "1/1m",
		TrustedProxies: []string{"192.0.2.1"}, // the load balancer
		AuditLog:       io.Discard,
	})
	if err != nil {
		log.Fatal(err)
	}
	h := w.Middleware(app)

	for _, client := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.1"} {
		r := httptest.NewRequest("GET", "/", nil) // from 192.0.2.1
		r.Header.Set("X-Forwarded-For", client)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		fmt.Println(client, rec.Code)
	}
	// Output:
	// 198.51.100.1 200
	// 198.51.100.2 200
	// 198.51.100.1 429
}

// The middleware removes X-Prismwaf-* request headers, which the prismwaf
// command uses to pass its results to the backend, so that handlers never
// see values that a client made up. See docs/internal-headers.md.
func Example_internalHeaders() {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Printf("verified=%q country=%q agent=%q\n",
			r.Header.Get("X-Prismwaf-Bot-Verified"), r.Header.Get("X_Prismwaf_Country"), r.Header.Get("User-Agent"))
	})

	w, err := prismwaf.New(prismwaf.Options{AuditLog: io.Discard})
	if err != nil {
		log.Fatal(err)
	}

	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", "curl/8.5.0")
	r.Header.Set("X-Prismwaf-Bot-Verified", "true")
	r.Header["X_Prismwaf_Country"] = []string{"JP"} // as some servers read it
	w.Middleware(app).ServeHTTP(httptest.NewRecorder(), r)
	// Output:
	// verified="" country="" agent="curl/8.5.0"
}

// With Bot, each request is scored, and handlers read the result from
// headers that clients cannot forge. Likely bots, such as scripts, get a
// challenge page that a browser solves on its own.
func Example_botProtection() {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "category=%s verified=%s", r.Header.Get(prismwaf.HeaderBotCategory), r.Header.Get(prismwaf.HeaderBotVerified))
	})

	w, err := prismwaf.New(prismwaf.Options{
		Bot:      &prismwaf.BotOptions{ChallengeScore: 50},
		AuditLog: io.Discard,
	})
	if err != nil {
		log.Fatal(err)
	}
	h := w.Middleware(app)

	browser := httptest.NewRequest("GET", "/", nil)
	browser.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	browser.Header.Set("Accept", "text/html")
	browser.Header.Set("Accept-Language", "en")
	browser.Header.Set("Accept-Encoding", "gzip")
	browser.Header.Set("X-Prismwaf-Bot-Verified", "true") // replaced
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, browser)
	fmt.Println(rec.Code, rec.Body.String())

	script := httptest.NewRequest("GET", "/", nil)
	script.Header.Set("User-Agent", "python-requests/2.32.3")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, script)
	fmt.Println(rec.Code, rec.Header().Get("Content-Type"))
	// Output:
	// 200 category=browser verified=false
	// 403 text/html; charset=utf-8
}
