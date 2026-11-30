package geo

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmc-labo/prism-waf/internal/geo/geotest"
)

// benchCountries are the countries of the large benchmark database.
var benchCountries = []string{
	"US", "CN", "JP", "DE", "GB", "FR", "KR", "BR", "IN", "RU",
	"CA", "AU", "IT", "ES", "NL", "SE", "PL", "TW", "SG", "HK",
}

// benchNetworks is the number of IPv4 /24 networks in the large benchmark
// database. Real country databases have 300,000 to 1,000,000 networks,
// most of them IPv4; the search tree is as deep for fewer networks, so
// the lookup costs about the same.
const benchNetworks = 200_000

// largeDB returns the path of a database with benchNetworks IPv4 networks
// spread over the address space, 20,000 IPv6 networks and the records of
// testNetworks, and an address in each IPv4 network. The database is
// written once per test binary run.
func largeDB(b *testing.B) (string, []netip.Addr) {
	b.Helper()
	large.once.Do(func() { large.path, large.addrs, large.err = writeLargeDB() })
	if large.err != nil {
		b.Fatal(large.err)
	}
	return large.path, large.addrs
}

var large struct {
	once  sync.Once
	path  string
	addrs []netip.Addr
	err   error
}

var benchDir string

func TestMain(m *testing.M) {
	code := m.Run()
	if benchDir != "" {
		os.RemoveAll(benchDir)
	}
	os.Exit(code)
}

func writeLargeDB() (string, []netip.Addr, error) {
	networks := map[string]any{}
	addrs := make([]netip.Addr, 0, benchNetworks)
	// 1.0.0.0 to 223.255.255.255 in steps of whole /24 networks.
	step := uint32((223 << 16) / benchNetworks)
	for i := range uint32(benchNetworks) {
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], (1<<24)+i*step*256)
		addr := netip.AddrFrom4(a)
		p := netip.PrefixFrom(addr, 24)
		if _, ok := testNetworks[p.String()]; ok || overlapsTestNetworks(p) {
			continue
		}
		networks[p.String()] = benchCountries[i%uint32(len(benchCountries))]
		addrs = append(addrs, addr.Next())
	}
	for i := range 20_000 {
		networks[fmt.Sprintf("2a00:%x::/32", i+1)] = benchCountries[i%len(benchCountries)]
	}
	for k, v := range testNetworks {
		networks[k] = v
	}
	dir, err := os.MkdirTemp("", "prismwaf-geo-bench")
	if err != nil {
		return "", nil, err
	}
	benchDir = dir
	path := filepath.Join(dir, "large.mmdb")
	return path, addrs, (geotest.DB{Networks: networks}).Write(path)
}

func overlapsTestNetworks(p netip.Prefix) bool {
	for k := range testNetworks {
		if netip.MustParsePrefix(k).Overlaps(p) {
			return true
		}
	}
	return false
}

func openBenchDB(b *testing.B, path string) *DB {
	b.Helper()
	d, err := OpenDB(path, nil)
	if err != nil {
		b.Fatal(err)
	}
	return d
}

// BenchmarkOpenDB measures loading and verifying a database at startup
// and at each reload.
func BenchmarkOpenDB(b *testing.B) {
	path, _ := largeDB(b)
	for b.Loop() {
		openBenchDB(b, path)
	}
	if fi, err := os.Stat(path); err == nil {
		b.ReportMetric(float64(fi.Size())/(1<<20), "MiB")
	}
}

// BenchmarkCountry measures the lookup of each record format. Records
// without "country" are decoded once per field in countryPaths.
func BenchmarkCountry(b *testing.B) {
	path, addrs := largeDB(b)
	d := openBenchDB(b, path)
	for _, bc := range []struct {
		name string
		addr string
	}{
		{"country", "203.0.113.1"},
		{"registered_country", "1.1.1.1"},
		{"IPinfo country_code", "198.51.100.200"},
		{"no country field", "192.0.2.1"},
		{"not in database", "240.0.0.1"},
		{"IPv6", "2001:db8:1::1"},
	} {
		a := netip.MustParseAddr(bc.addr)
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				d.Country(a)
			}
		})
	}
	// Different addresses each time, so that the tree nodes are not all
	// in the CPU cache.
	b.Run("random IPv4 networks", func(b *testing.B) {
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			d.Country(addrs[i%len(addrs)])
			i += 7919 // prime, to jump around
		}
	})
	if path := os.Getenv("PRISMWAF_BENCH_GEO_DB"); path != "" {
		// e.g. DB-IP IP to Country Lite; see docs/testing.md.
		real := openBenchDB(b, path)
		b.Run("real database", func(b *testing.B) {
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				real.Country(addrs[i%len(addrs)])
				i += 7919
			}
		})
	}
}

// BenchmarkCheck measures Filter.Check, which runs for every request when
// geo filtering is enabled.
func BenchmarkCheck(b *testing.B) {
	path, addrs := largeDB(b)
	d := openBenchDB(b, path)
	// The large database has no JP networks besides testNetworks', so most
	// of addrs are blocked.
	allowJP, _ := New(Config{DB: d, Allow: []string{"JP"}})
	exempt := make([]netip.Prefix, 100)
	for i := range exempt {
		exempt[i] = netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", 0x1000+i))
	}
	for _, bc := range []struct {
		name   string
		filter func() *Filter
		ip     func(i int) string
	}{
		{"private address", func() *Filter { return allowJP }, func(int) string { return "10.1.2.3" }},
		{"allowed", func() *Filter { return allowJP }, func(int) string { return "203.0.113.1" }},
		{"lookup only", func() *Filter {
			f, _ := New(Config{DB: d})
			return f
		}, func(i int) string { return addrs[i%len(addrs)].String() }},
		{"blocked, same client", func() *Filter { return allowJP }, func(int) string { return "8.8.8.8" }},
		{"blocked, new clients", func() *Filter {
			// Every client is new and needs a new audit event, as in an
			// attack from many addresses. From maxEvents clients on, the
			// expired events are searched for on every new client.
			f, _ := New(Config{DB: d, Allow: []string{"JP"}})
			return f
		}, func(i int) string { return distinctIPv4(addrs, i) }},
		{"blocked, new clients, full event map", func() *Filter {
			// maxEvents clients were blocked within the last minute.
			f, _ := New(Config{DB: d, Allow: []string{"JP"}})
			expires := time.Now().Add(eventInterval)
			for i := range maxEvents {
				a := netip.AddrFrom4([4]byte{100, byte(i >> 16), byte(i >> 8), byte(i)})
				f.events[netip.PrefixFrom(a, 32)] = event{"x", expires}
			}
			return f
		}, func(i int) string { return distinctIPv4(addrs, i) }},
		{"blocked, 100 exemptions", func() *Filter {
			f, _ := New(Config{DB: d, Allow: []string{"JP"}, Exempt: exempt})
			return f
		}, func(int) string { return "8.8.8.8" }},
	} {
		b.Run(bc.name, func(b *testing.B) {
			f := bc.filter()
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				f.Check(bc.ip(i))
				i++
			}
		})
	}
}

// distinctIPv4 returns a different address for each i, in the networks
// of addrs.
func distinctIPv4(addrs []netip.Addr, i int) string {
	a := addrs[i%len(addrs)].As4()
	a[3] = byte(1 + (i/len(addrs))%254)
	return netip.AddrFrom4(a).String()
}

// BenchmarkCheckParallel measures Check from many goroutines. Blocked
// clients share the mutex of the audit events; allowed ones share
// nothing.
func BenchmarkCheckParallel(b *testing.B) {
	path, addrs := largeDB(b)
	d := openBenchDB(b, path)
	for _, bc := range []struct {
		name string
		ip   func(i int) string
	}{
		{"allowed", func(int) string { return "203.0.113.1" }},
		{"blocked, same client", func(int) string { return "8.8.8.8" }},
		{"blocked, new clients", func(i int) string { return distinctIPv4(addrs, i) }},
	} {
		b.Run(bc.name, func(b *testing.B) {
			f, _ := New(Config{DB: d, Allow: []string{"JP"}})
			var next atomic.Int64
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					f.Check(bc.ip(int(next.Add(1))))
				}
			})
		})
	}
}
