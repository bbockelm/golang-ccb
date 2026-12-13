package ccbserver

import (
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Synthetic prefix-to-AS data the size of the full routing tables: about a
// million IPv4 prefixes and two hundred thousand IPv6 ones, half of them
// more-specifics of a shorter prefix, with lengths and origin counts in
// roughly the proportions of the real tables.

const (
	benchV4Prefixes = 1_000_000
	benchV6Prefixes = 200_000
	benchASNs       = 75_000
)

var (
	benchOnce        sync.Once
	benchV4, benchV6 []byte // gzip-compressed files
	benchProbes      []netip.Addr
)

func benchOrigin(rng *rand.Rand) string {
	asn := func() uint32 { return uint32(1 + rng.IntN(1+rng.IntN(benchASNs))) }
	switch rng.IntN(100) {
	case 0:
		return fmt.Sprintf("%d_%d", asn(), asn())
	case 1:
		return fmt.Sprintf("%d,%d", asn(), asn())
	}
	return fmt.Sprint(asn())
}

// benchLen draws a prefix length from weights, indexed from minLen.
func benchLen(rng *rand.Rand, minLen int, weights []int) int {
	total := 0
	for _, w := range weights {
		total += w
	}
	n := rng.IntN(total)
	for i, w := range weights {
		if n < w {
			return minLen + i
		}
		n -= w
	}
	return minLen + len(weights) - 1
}

// v4 lengths /8../24: mostly /24, then /22, /23, /16, /20, /21.
var benchV4Weights = []int{1, 0, 0, 0, 1, 1, 2, 2, 40, 18, 22, 32, 50, 50, 120, 90, 560}

// v6 lengths /16../64 in steps of one: /48 dominates, then /32, /44, /40, /36.
func benchV6Len(rng *rand.Rand) int {
	switch n := rng.IntN(100); {
	case n < 55:
		return 48
	case n < 65:
		return 32
	case n < 75:
		return 44
	case n < 82:
		return 40
	case n < 87:
		return 36
	case n < 92:
		return 29 + rng.IntN(3)
	case n < 97:
		return 45 + rng.IntN(3)
	}
	return 49 + rng.IntN(16)
}

func randomIn(rng *rand.Rand, parent netip.Prefix, bits int) netip.Prefix {
	b := parent.Addr().AsSlice()
	for i := parent.Bits(); i < bits; i++ {
		if rng.IntN(2) == 1 {
			b[i/8] |= 0x80 >> (i % 8)
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(a, bits).Masked()
}

func benchData(tb testing.TB) {
	benchOnce.Do(func() {
		rng := rand.New(rand.NewPCG(1, 2))
		var v4, v6 strings.Builder
		var parents []netip.Prefix
		// The real files list each prefix once.
		seen := map[netip.Prefix]bool{}
		unicast := netip.MustParsePrefix("0.0.0.0/0")
		for len(seen) < benchV4Prefixes {
			var p netip.Prefix
			if len(parents) > 0 && rng.IntN(2) == 0 {
				parent := parents[rng.IntN(len(parents))]
				p = randomIn(rng, parent, parent.Bits()+1+rng.IntN(24-parent.Bits()))
			} else {
				p = randomIn(rng, unicast, benchLen(rng, 8, benchV4Weights))
				for p.Addr().As4()[0] == 0 || p.Addr().As4()[0] >= 224 {
					p = randomIn(rng, unicast, p.Bits())
				}
				if p.Bits() < 24 {
					parents = append(parents, p)
				}
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			fmt.Fprintf(&v4, "%s\t%d\t%s\n", p.Addr(), p.Bits(), benchOrigin(rng))
		}
		parents = parents[:0]
		clear(seen)
		global := netip.MustParsePrefix("2000::/3")
		for len(seen) < benchV6Prefixes {
			var p netip.Prefix
			if len(parents) > 0 && rng.IntN(2) == 0 {
				parent := parents[rng.IntN(len(parents))]
				p = randomIn(rng, parent, parent.Bits()+1+rng.IntN(64-parent.Bits()))
			} else {
				p = randomIn(rng, global, benchV6Len(rng))
				if p.Bits() < 48 {
					parents = append(parents, p)
				}
			}
			if seen[p] {
				continue
			}
			seen[p] = true
			fmt.Fprintf(&v6, "%s\t%d\t%s\n", p.Addr(), p.Bits(), benchOrigin(rng))
		}
		benchV4, benchV6 = gz(tb, v4.String()), gz(tb, v6.String())

		// Probes: addresses inside announced prefixes and random ones.
		tbl := benchTable(tb)
		for len(benchProbes) < 1<<16 {
			var b [4]byte
			for i := range b {
				b[i] = byte(rng.IntN(256))
			}
			a := netip.AddrFrom4(b)
			if len(tbl.Origins(a)) > 0 || rng.IntN(4) == 0 {
				benchProbes = append(benchProbes, a)
			}
		}
		for range 1 << 14 {
			benchProbes = append(benchProbes, randomIn(rng, global, 128).Addr())
		}
		rng.Shuffle(len(benchProbes), func(i, j int) { benchProbes[i], benchProbes[j] = benchProbes[j], benchProbes[i] })
	})
}

func benchTable(tb testing.TB) *ASNTable {
	tbl, err := ParseASNTable([]string{"v4", "v6"}, []io.Reader{bytes.NewReader(benchV4), bytes.NewReader(benchV6)})
	if err != nil {
		tb.Fatal(err)
	}
	return tbl
}

// BenchmarkASNTableLoad parses and builds the full-size tables from their
// compressed files, and reports the memory the finished table holds.
func BenchmarkASNTableLoad(b *testing.B) {
	benchData(b)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	tbl := benchTable(b)
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(tbl)
	for b.Loop() {
		benchTable(b)
	}
	i := tbl.Info()
	b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/(1<<20), "table-MiB")
	b.ReportMetric(float64(i.PrefixesV4+i.PrefixesV6), "prefixes")
	b.ReportMetric(float64(i.Ranges), "ranges")
	b.ReportMetric(float64(i.OriginSets), "origin-sets")
	b.ReportMetric(float64(len(benchV4)+len(benchV6))/(1<<20), "gz-MiB")
}

// BenchmarkASNLookup is one Origins lookup in the full-size tables, an
// IPv4 or IPv6 address chosen at random (mostly announced ones).
func BenchmarkASNLookup(b *testing.B) {
	benchData(b)
	tbl := benchTable(b)
	n := 0
	for b.Loop() {
		_ = tbl.Origins(benchProbes[n%len(benchProbes)])
		n++
	}
}

// BenchmarkASNLookupV4 and V6 are lookups of one family only.
func BenchmarkASNLookupV4(b *testing.B) { benchLookupFamily(b, true) }
func BenchmarkASNLookupV6(b *testing.B) { benchLookupFamily(b, false) }

func benchLookupFamily(b *testing.B, v4 bool) {
	benchData(b)
	tbl := benchTable(b)
	var probes []netip.Addr
	for _, a := range benchProbes {
		if a.Is4() == v4 {
			probes = append(probes, a)
		}
	}
	n := 0
	for b.Loop() {
		_ = tbl.Origins(probes[n%len(probes)])
		n++
	}
}

// BenchmarkClassifyASN is a classification as the accept path does it, in a
// policy with two CIDR classes and a class of 40 ASNs, against the
// full-size tables.
func BenchmarkClassifyASN(b *testing.B) {
	benchData(b)
	asns := make([]uint32, 40)
	for i := range asns {
		asns[i] = uint32(1 + i*37)
	}
	p, err := compilePolicy(Limits{ASNTable: benchTable(b), Classes: []NetworkClass{
		{Name: "CAMPUS", Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}},
		{Name: "LAB", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
		{Name: "POOL", ASNs: asns},
	}})
	if err != nil {
		b.Fatal(err)
	}
	n := 0
	for b.Loop() {
		_ = p.classify(benchProbes[n%len(benchProbes)])
		n++
	}
}
