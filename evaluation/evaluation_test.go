package evaluation_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmc-labo/prism-waf/internal/plaincoraza"
	"github.com/cmc-labo/prism-waf/prismwaf"
)

// engine is one configuration that is evaluated.
type engine struct {
	name string
	opts prismwaf.Options
	crs  bool
	// url, if set, is another WAF to send the requests to over HTTP
	// instead of PrismWAF, e.g. ModSecurity (see externalEngines).
	url string
	// wrap, if set, is another WAF in this process instead of PrismWAF.
	wrap func(http.Handler) (http.Handler, error)
}

// corazaEngines are Coraza's own middleware with the CRS, without PrismWAF,
// evaluated when PRISMWAF_EVAL_CORAZA is set. See docs/coraza-comparison.md.
var corazaEngines = []engine{
	{name: "coraza PL1", crs: true, wrap: func(h http.Handler) (http.Handler, error) {
		return plaincoraza.Wrap(h, plaincoraza.Config{})
	}},
	{name: "coraza PL2", crs: true, wrap: func(h http.Handler) (http.Handler, error) {
		return plaincoraza.Wrap(h, plaincoraza.Config{ParanoiaLevel: 2})
	}},
}

var engines = []engine{
	{name: "builtin", opts: prismwaf.Options{Engine: prismwaf.EngineBuiltin}},
	{name: "crs PL1", opts: prismwaf.Options{Engine: prismwaf.EngineCRS}, crs: true},
	{name: "crs PL2", opts: prismwaf.Options{Engine: prismwaf.EngineCRS, CRSParanoiaLevel: 2}, crs: true},
	{name: "both", opts: prismwaf.Options{Engine: prismwaf.EngineBoth}, crs: true},
}

// externalEngines returns the WAFs named by PRISMWAF_EVAL_TARGETS, a
// comma-separated list of name=URL, such as
//
//	PRISMWAF_EVAL_TARGETS="modsecurity PL1=http://127.0.0.1:8091,modsecurity PL2=http://127.0.0.1:8092"
//
// Each must forward clean requests to an application that answers 200.
// See modsecurity/compose.yaml.
func externalEngines(t testing.TB) []engine {
	var out []engine
	for _, v := range strings.Split(os.Getenv("PRISMWAF_EVAL_TARGETS"), ",") {
		if strings.TrimSpace(v) == "" {
			continue
		}
		name, u, ok := strings.Cut(v, "=")
		if !ok {
			t.Fatalf("PRISMWAF_EVAL_TARGETS: %q is not name=URL", v)
		}
		out = append(out, engine{name: strings.TrimSpace(name), url: strings.TrimRight(strings.TrimSpace(u), "/")})
	}
	return out
}

// Placements of a value in a request.
const (
	placeQuery  = "query"
	placeForm   = "form"
	placeJSON   = "json"
	placeHeader = "header"
	placeXML    = "xml body"
)

// placements returns where the values of a category are sent.
func placements(category string) []string {
	switch category {
	case "xxe":
		return []string{placeXML}
	case "log4shell":
		return []string{placeQuery, placeForm, placeJSON, placeHeader}
	}
	return []string{placeQuery, placeForm, placeJSON}
}

// sample is one value of a corpus file.
type sample struct {
	category string // file name without .txt
	value    string
}

// loadCorpus reads testdata/<dir>/*.txt.
func loadCorpus(t testing.TB, dir string) (categories []string, samples []sample) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", dir, "*.txt"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no corpus files in testdata/%s: %v", dir, err)
	}
	for _, f := range files {
		category := strings.TrimSuffix(filepath.Base(f), ".txt")
		categories = append(categories, category)
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			line := sc.Text()
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "# ") || line == "#" {
				continue
			}
			samples = append(samples, sample{category: category, value: line})
		}
		fh.Close()
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
	}
	return categories, samples
}

// newRequest builds a request that carries value at place, with the
// headers of a browser, so that the CRS's protocol rules do not count.
func newRequest(place, value string) *http.Request {
	var r *http.Request
	switch place {
	case placeQuery, placeHeader:
		target := "/search?q=shoes"
		if place == placeQuery {
			target = "/search?q=" + url.QueryEscape(value)
		}
		r = httptest.NewRequest(http.MethodGet, target, nil)
	case placeForm:
		r = httptest.NewRequest(http.MethodPost, "/comments", strings.NewReader("comment="+url.QueryEscape(value)))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	case placeJSON:
		body, _ := json.Marshal(map[string]string{"comment": value})
		r = httptest.NewRequest(http.MethodPost, "/api/comments", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
	case placeXML:
		r = httptest.NewRequest(http.MethodPost, "/api/import", strings.NewReader(value))
		r.Header.Set("Content-Type", "application/xml")
	default:
		panic("unknown placement " + place)
	}
	r.Host = "app.example"
	r.RemoteAddr = "192.0.2.10:51234"
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
	if place == placeHeader {
		r.Header.Set("User-Agent", value)
	}
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	return r
}

// outcome is the result of one request.
type outcome struct {
	sample
	place  string
	status int // 200 if the application got the request
}

func (o outcome) blocked() bool { return o.status != http.StatusOK }

// run sends every sample in each of its placements through the WAF of e and
// returns the outcomes, in the order of the samples.
func run(t testing.TB, e engine, samples []sample) []outcome {
	t.Helper()
	var h http.Handler
	ok := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		rw.WriteHeader(http.StatusOK)
	})
	switch {
	case e.url != "":
		h = forwarder(t, e.url)
	case e.wrap != nil:
		// Over a real HTTP connection: requests built with httptest lack
		// the Content-Length header that clients send, and Coraza's
		// middleware does not add it (PrismWAF does), so CRS rule 920180
		// would count against every body.
		wrapped, err := e.wrap(ok)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(wrapped)
		defer srv.Close()
		h = forwarder(t, srv.URL)
	default:
		opts := e.opts
		opts.AuditLog = io.Discard
		opts.Logger = slog.New(slog.DiscardHandler)
		w, err := prismwaf.New(opts)
		if err != nil {
			t.Fatal(err)
		}
		h = w.Middleware(ok)
	}

	var out []outcome
	for _, s := range samples {
		for _, p := range placements(s.category) {
			out = append(out, outcome{sample: s, place: p})
		}
	}
	// The CRS takes a few milliseconds a request; spread the work.
	var wg sync.WaitGroup
	next := make(chan int)
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, newRequest(out[i].place, out[i].value))
				out[i].status = rec.Code
			}
		}()
	}
	for i := range out {
		next <- i
	}
	close(next)
	wg.Wait()
	return out
}

// forwarder returns a handler that sends each request to the WAF at base
// and answers with its status. A request that cannot be sent fails the
// test: it would otherwise count as blocked.
func forwarder(t testing.TB, base string) http.Handler {
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{MaxIdleConnsPerHost: 16},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequest(r.Method, base+r.URL.RequestURI(), r.Body)
		if err != nil {
			t.Errorf("%s: %v", base, err)
			return
		}
		req.Header = r.Header.Clone()
		req.Host = r.Host
		req.ContentLength = r.ContentLength
		resp, err := client.Do(req)
		if err != nil {
			t.Errorf("%s %s: %v", r.Method, r.URL, err)
			rw.WriteHeader(599)
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		rw.WriteHeader(resp.StatusCode)
	})
}

// tally counts blocked requests.
type tally struct{ blocked, total int }

func (c *tally) add(o outcome) {
	c.total++
	if o.blocked() {
		c.blocked++
	}
}

func (c tally) rate() float64 {
	if c.total == 0 {
		return 0
	}
	return 100 * float64(c.blocked) / float64(c.total)
}

// results holds the outcomes of every engine.
type results struct {
	attackCategories, benignCategories []string
	attacks, benign                    map[string][]outcome // by engine name
	engines                            []engine
	elapsed                            map[string]time.Duration
}

func evaluate(t testing.TB, withCRS, withExternal bool) *results {
	t.Helper()
	res := &results{attacks: map[string][]outcome{}, benign: map[string][]outcome{}, elapsed: map[string]time.Duration{}}
	var attacks, benign []sample
	res.attackCategories, attacks = loadCorpus(t, "attacks")
	res.benignCategories, benign = loadCorpus(t, "benign")
	all := engines
	if withExternal {
		if os.Getenv("PRISMWAF_EVAL_CORAZA") != "" {
			all = append(slices.Clip(all), corazaEngines...)
		}
		all = append(slices.Clip(all), externalEngines(t)...)
	}
	for _, e := range all {
		if e.crs && !withCRS {
			continue
		}
		start := time.Now()
		res.attacks[e.name] = run(t, e, attacks)
		res.benign[e.name] = run(t, e, benign)
		res.elapsed[e.name] = time.Since(start)
		res.engines = append(res.engines, e)
	}
	return res
}

// byCategory sums the outcomes of each category, optionally only for one
// placement.
func byCategory(outs []outcome, place string) map[string]*tally {
	m := map[string]*tally{}
	for _, o := range outs {
		if place != "" && o.place != place {
			continue
		}
		if m[o.category] == nil {
			m[o.category] = &tally{}
		}
		m[o.category].add(o)
	}
	return m
}

func total(outs []outcome, keep func(outcome) bool) tally {
	var c tally
	for _, o := range outs {
		if keep == nil || keep(o) {
			c.add(o)
		}
	}
	return c
}

// TestDetection guards the measured results of the built-in signatures,
// which are fast enough to check on every run, and of the CRS outside
// -short. The floors are a little below the results in
// docs/detection-results.md, so that a change that makes detection worse
// fails here.
func TestDetection(t *testing.T) {
	res := evaluate(t, !testing.Short(), false)

	// Minimum detection rate in percent, over every placement.
	minDetection := map[string]map[string]float64{
		"builtin": {"sqli": 65, "xss": 97, "path-traversal": 85, "command-injection": 70, "log4shell": 100, "xxe": 100},
		"crs PL1": {"sqli": 93, "xss": 97, "path-traversal": 90, "command-injection": 73, "log4shell": 100},
		"both":    {"sqli": 97, "xss": 98, "path-traversal": 95, "command-injection": 87, "log4shell": 100, "xxe": 100},
	}
	// Maximum false positives (blocked legitimate requests), outside the
	// technical content.
	maxFalsePositives := map[string]int{"builtin": 0, "crs PL1": 6, "both": 6}

	for _, e := range res.engines {
		cats := byCategory(res.attacks[e.name], "")
		for cat, min := range minDetection[e.name] {
			if c := cats[cat]; c == nil || c.rate() < min {
				t.Errorf("%s: %s detection %.1f%%, want at least %.0f%%", e.name, cat, c.rate(), min)
			}
		}
		if max, ok := maxFalsePositives[e.name]; ok {
			fp := total(res.benign[e.name], func(o outcome) bool { return o.category != "technical" && o.blocked() })
			if fp.total > max {
				var list []string
				for _, o := range res.benign[e.name] {
					if o.category != "technical" && o.blocked() {
						list = append(list, fmt.Sprintf("%s %q (%d)", o.place, o.value, o.status))
					}
				}
				t.Errorf("%s: %d false positives, want at most %d:\n%s", e.name, fp.total, max, strings.Join(list, "\n"))
			}
		}
	}
}

// TestReport writes the results as Markdown to the file named by
// PRISMWAF_EVAL_REPORT.
func TestReport(t *testing.T) {
	path := os.Getenv("PRISMWAF_EVAL_REPORT")
	if path == "" {
		t.Skip("set PRISMWAF_EVAL_REPORT to a file name to write the report")
	}
	res := evaluate(t, true, true)
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	// The report links to docs/security-testing.md, relative to where it is.
	docs, _ := filepath.Abs(filepath.Join("..", "docs"))
	docsLink, err := filepath.Rel(filepath.Dir(abs), docs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(report(res, filepath.ToSlash(docsLink))), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", path)
}

// report returns the results as Markdown; docs is the path from the report
// to the docs directory.
func report(res *results, docs string) string {
	var b strings.Builder
	p := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	header := func(first string) {
		p("| %s |", first)
		for _, e := range res.engines {
			p(" `%s` |", e.name)
		}
		p("\n|---|")
		for range res.engines {
			p("---:|")
		}
		p("\n")
	}
	cell := func(c *tally) string {
		if c == nil || c.total == 0 {
			return "–"
		}
		return fmt.Sprintf("%.1f %% (%d/%d)", c.rate(), c.blocked, c.total)
	}
	countAttacks := func(cat string) int {
		n := 0
		for _, o := range res.attacks[res.engines[0].name] {
			if o.category == cat && o.place == placements(cat)[0] {
				n++
			}
		}
		return n
	}
	countBenign := func(cat string) int {
		n := 0
		for _, o := range res.benign[res.engines[0].name] {
			if o.category == cat && o.place == placeQuery {
				n++
			}
		}
		return n
	}

	p("# Detection results\n\n")
	var external []string
	for _, e := range res.engines {
		if e.url != "" || e.wrap != nil {
			external = append(external, "`"+e.name+"`")
		}
	}
	if len(external) == 0 {
		p("Generated by `PRISMWAF_EVAL_REPORT=../docs/detection-results.md go test -run TestReport ./evaluation/`\n")
	} else {
		p("Generated by `PRISMWAF_EVAL_TARGETS=... PRISMWAF_EVAL_REPORT=... go test -run TestReport ./evaluation/`\n")
	}
	p("on %s with %s (%s/%s). See [Security testing](%s)\n", time.Now().Format("2006-01-02"), runtime.Version(), runtime.GOOS, runtime.GOARCH, path.Join(docs, "security-testing.md"))
	p("for the method and how to read these numbers.\n\n")
	p("Engines: `builtin` is the built-in signatures, `crs PL1` and `crs PL2`\n")
	p("the OWASP Core Rule Set at paranoia level 1 (the default) and 2 with\n")
	p("anomaly threshold 5, `both` the signatures and the CRS at level 1.\n")
	if len(external) > 0 {
		p("%s: other WAFs or proxies, sent the same requests (`coraza`: Coraza's own\n", strings.Join(external, ", "))
		p("middleware with the CRS, without PrismWAF; others over HTTP).\n")
	}
	p("\n")

	p("## Detection rate by attack type\n\n")
	p("Blocked attack requests, over every placement of each payload.\n\n")
	header("Attack type (payloads)")
	for _, cat := range res.attackCategories {
		p("| %s (%d) |", cat, countAttacks(cat))
		for _, e := range res.engines {
			p(" %s |", cell(byCategory(res.attacks[e.name], "")[cat]))
		}
		p("\n")
	}
	p("| **All** |")
	for _, e := range res.engines {
		c := total(res.attacks[e.name], nil)
		p(" **%s** |", cell(&c))
	}
	p("\n\n")

	p("## Detection rate by placement\n\n")
	for _, cat := range res.attackCategories {
		places := placements(cat)
		if len(places) < 2 {
			continue
		}
		p("### %s\n\n", cat)
		header("Placement")
		for _, place := range places {
			p("| %s |", place)
			for _, e := range res.engines {
				p(" %s |", cell(byCategory(res.attacks[e.name], place)[cat]))
			}
			p("\n")
		}
		p("\n")
	}

	p("## False positives\n\n")
	p("Blocked legitimate requests, over every placement (query, form, JSON) of\n")
	p("each value. `technical` is developer content that legitimately contains\n")
	p("SQL, HTML or shell syntax.\n\n")
	header("Input (values)")
	for _, cat := range res.benignCategories {
		p("| %s (%d) |", cat, countBenign(cat))
		for _, e := range res.engines {
			p(" %s |", cell(byCategory(res.benign[e.name], "")[cat]))
		}
		p("\n")
	}
	p("| **All but technical** |")
	for _, e := range res.engines {
		c := total(res.benign[e.name], func(o outcome) bool { return o.category != "technical" })
		p(" **%s** |", cell(&c))
	}
	p("\n\n")

	p("## Missed attacks\n\n")
	p("Payloads that were not blocked in at least one placement.\n\n")
	for _, e := range res.engines {
		misses := details(res.attacks[e.name], func(o outcome) bool { return !o.blocked() })
		p("<details><summary><code>%s</code>: %d</summary>\n\n", e.name, len(misses))
		writeList(&b, misses)
		p("</details>\n\n")
	}

	p("## Blocked legitimate requests\n\n")
	for _, e := range res.engines {
		fps := details(res.benign[e.name], outcome.blocked)
		p("<details><summary><code>%s</code>: %d</summary>\n\n", e.name, len(fps))
		writeList(&b, fps)
		p("</details>\n\n")
	}
	return b.String()
}

// detail is one value with the placements it applies to.
type detail struct {
	category, value string
	places          []string
}

// details groups the outcomes for which keep is true by value.
func details(outs []outcome, keep func(outcome) bool) []detail {
	var out []detail
	idx := map[sample]int{}
	for _, o := range outs {
		if !keep(o) {
			continue
		}
		i, ok := idx[o.sample]
		if !ok {
			i = len(out)
			idx[o.sample] = i
			out = append(out, detail{category: o.category, value: o.value})
		}
		place := o.place
		if o.blocked() {
			place = fmt.Sprintf("%s %d", o.place, o.status)
		}
		out[i].places = append(out[i].places, place)
	}
	return out
}

func writeList(b *strings.Builder, ds []detail) {
	if len(ds) == 0 {
		b.WriteString("None.\n\n")
		return
	}
	b.WriteString("| Type | Value | Placements |\n|---|---|---|\n")
	for _, d := range ds {
		v := strings.NewReplacer("|", `\|`, "`", "'").Replace(d.value)
		fmt.Fprintf(b, "| %s | `%s` | %s |\n", d.category, v, strings.Join(slices.Compact(d.places), ", "))
	}
	b.WriteString("\n")
}
