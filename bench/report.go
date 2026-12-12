package main

import (
	"fmt"
	"slices"
	"strings"
)

// key identifies the runs of one measurement.
type key struct{ ruleset, pattern, load string }

// medians returns the result of the median run of each measurement, by
// throughput for "max" and by p99 latency for fixed rates.
func medians(results []Result) map[key]Result {
	groups := map[key][]Result{}
	for _, r := range results {
		k := key{r.Ruleset, r.Pattern, r.Load}
		groups[k] = append(groups[k], r)
	}
	out := map[key]Result{}
	for k, rs := range groups {
		slices.SortFunc(rs, func(a, b Result) int {
			if k.load == "max" {
				return cmpFloat(a.RPS, b.RPS)
			}
			return cmpFloat(a.P99, b.P99)
		})
		out[k] = rs[len(rs)/2]
	}
	return out
}

func cmpFloat(a, b float64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func markdown(rep Report) string {
	m := medians(rep.Results)
	var rss, ps []string
	for _, r := range rep.Rulesets {
		if hasRuleset(m, r.Name) {
			rss = append(rss, r.Name)
		}
	}
	for _, p := range rep.Patterns {
		if hasPattern(m, p.Name) {
			ps = append(ps, p.Name)
		}
	}
	var b strings.Builder
	h := rep.Host
	fmt.Fprintf(&b, "# PrismWAF benchmark results\n\n%s, %s/%s, %d CPUs (%s), %d MiB, kernel %s, %s. PrismWAF on CPUs %q, load generator and backend on %q. Median of %v runs. PrismWAF is started afresh for each pattern; \"crashed\" means that it ended during the measurement, e.g. killed by the kernel for lack of memory.\n\n",
		rep.Date, h.OS, h.Arch, h.CPUs, h.CPU, h.MemoryMiB, h.Kernel, h.Go, h.WAFCPUs, h.BenchCPUs, rep.Options.(map[string]any)["runs"])

	table := func(title string, cell func(r Result) string, load string) {
		fmt.Fprintf(&b, "## %s\n\n| Ruleset |", title)
		for _, p := range ps {
			fmt.Fprintf(&b, " %s |", p)
		}
		b.WriteString("\n|---|")
		b.WriteString(strings.Repeat("---:|", len(ps)))
		b.WriteString("\n")
		for _, rs := range rss {
			fmt.Fprintf(&b, "| %s |", rs)
			for _, p := range ps {
				r, ok := m[key{rs, p, load}]
				if !ok {
					b.WriteString(" |")
					continue
				}
				if r.WAFExit != "" {
					// PrismWAF ended during the measurement.
					b.WriteString(" crashed |")
					continue
				}
				fmt.Fprintf(&b, " %s |", cell(r))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	table("Throughput (requests/s)", func(r Result) string { return fmt.Sprintf("%.0f", r.RPS) }, "max")
	table("PrismWAF CPU time per request (µs)", func(r Result) string {
		if r.CPUPerRequest == 0 {
			return "–"
		}
		return fmt.Sprintf("%.0f", r.CPUPerRequest)
	}, "max")
	table("PrismWAF CPU use at max throughput (cores)", func(r Result) string {
		if r.WAFCPUUtil == 0 {
			return "–"
		}
		return fmt.Sprintf("%.2f", r.WAFCPUUtil)
	}, "max")
	table("Latency at max throughput, p50 / p99 (ms)", func(r Result) string { return fmt.Sprintf("%.2f / %.2f", r.P50, r.P99) }, "max")
	table("Latency at light load, p50 / p99 / p99.9 (ms)", func(r Result) string {
		return fmt.Sprintf("%.2f / %.2f / %.2f", r.P50, r.P99, r.P999)
	}, "light")
	table("Latency at half of max throughput, p50 / p99 / p99.9 (ms)", func(r Result) string {
		return fmt.Sprintf("%.2f / %.2f / %.2f", r.P50, r.P99, r.P999)
	}, "half")
	table("Peak memory of PrismWAF (MiB)", func(r Result) string { return fmt.Sprintf("%.0f", r.WAFRSS) }, "max")
	table("Errors and statuses at max throughput", func(r Result) string {
		var s []string
		for _, code := range []string{"200", "403", "429"} {
			if n := r.Statuses[code]; n > 0 {
				s = append(s, fmt.Sprintf("%s: %d", code, n))
			}
		}
		for code, n := range r.Statuses {
			if code != "200" && code != "403" && code != "429" {
				s = append(s, fmt.Sprintf("%s: %d", code, n))
			}
		}
		if r.Errors > 0 {
			s = append(s, fmt.Sprintf("errors: %d", r.Errors))
		}
		return strings.Join(s, ", ")
	}, "max")
	return b.String()
}

func hasRuleset(m map[key]Result, name string) bool {
	for k := range m {
		if k.ruleset == name {
			return true
		}
	}
	return false
}

func hasPattern(m map[key]Result, name string) bool {
	for k := range m {
		if k.pattern == name {
			return true
		}
	}
	return false
}
