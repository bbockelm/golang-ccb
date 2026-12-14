package ccbserver

import (
	"bytes"
	"io"
	"net/netip"
	"testing"

	"github.com/bbockelm/golang-ccb/asn/asntest"
)

// BenchmarkClassifyASN is a classification as the accept path does it, in a
// policy with two CIDR classes and a class of 40 ASNs, against the
// full-size tables.
func BenchmarkClassifyASN(b *testing.B) {
	v4, v6 := asntest.FullSizeTables(b)
	tbl, err := ParseASNTable([]string{"v4", "v6"}, []io.Reader{bytes.NewReader(v4), bytes.NewReader(v6)})
	if err != nil {
		b.Fatal(err)
	}
	probes := asntest.Probes(1<<16+1<<14, func(a netip.Addr) bool { return len(tbl.Origins(a)) > 0 })
	asns := make([]uint32, 40)
	for i := range asns {
		asns[i] = uint32(1 + i*37)
	}
	p, err := compilePolicy(Limits{ASNTable: tbl, Classes: []NetworkClass{
		{Name: "CAMPUS", Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}},
		{Name: "LAB", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
		{Name: "POOL", ASNs: asns},
	}})
	if err != nil {
		b.Fatal(err)
	}
	n := 0
	for b.Loop() {
		_ = p.classify(probes[n%len(probes)])
		n++
	}
}
