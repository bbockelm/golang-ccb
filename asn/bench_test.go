package asn

import (
	"bytes"
	"io"
	"net/netip"
	"runtime"
	"sync"
	"testing"

	"github.com/bbockelm/golang-ccb/asn/asntest"
)

var (
	benchOnce        sync.Once
	benchV4, benchV6 []byte // gzip-compressed files
	benchProbes      []netip.Addr
)

// benchData makes the full-size tables (asntest.FullSizeTables) and the
// addresses to look up in them.
func benchData(tb testing.TB) {
	benchOnce.Do(func() {
		benchV4, benchV6 = asntest.FullSizeTables(tb)
		tbl := benchTable(tb)
		benchProbes = asntest.Probes(1<<16+1<<14, func(a netip.Addr) bool { return len(tbl.Origins(a)) > 0 })
	})
}

func benchTable(tb testing.TB) *Table {
	tbl, err := ParseTable([]string{"v4", "v6"}, []io.Reader{bytes.NewReader(benchV4), bytes.NewReader(benchV6)})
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
