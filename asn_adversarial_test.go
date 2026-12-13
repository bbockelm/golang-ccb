package ccbserver

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// mappedAsIPv4 is the reference's reading of an IPv4-mapped IPv6 prefix
// (::ffff:a.b.c.d/96 and longer), as the parser reads it: the IPv4 prefix
// it maps, or nothing if that is wider than an IPv4 /8.
func mappedAsIPv4(prefixes []refPrefix) []refPrefix {
	out := make([]refPrefix, 0, len(prefixes))
	for _, r := range prefixes {
		if a := r.p.Addr(); a.Is4In6() && r.p.Bits() >= 96 {
			if r.p.Bits() < 96+minMappedBits {
				continue
			}
			r.p = netip.PrefixFrom(a.Unmap(), r.p.Bits()-96)
		}
		out = append(out, r)
	}
	return out
}

// adversarialPrefixes clusters prefixes on index-bucket boundaries and the
// ends of both address spaces, with chains of nested prefixes that share
// their last address, parents and children with equal origin sets, and AS
// set / multi-origin members.
func adversarialPrefixes(rng *rand.Rand) []refPrefix {
	var out []refPrefix
	add := func(p string, asns ...uint32) {
		out = append(out, refPrefix{netip.MustParsePrefix(p).Masked(), asns})
	}
	pick := func() []uint32 {
		// Few distinct sets, so parents and children often share one.
		switch rng.IntN(4) {
		case 0:
			return []uint32{1}
		case 1:
			return []uint32{2}
		case 2:
			return []uint32{1, 2}
		}
		return []uint32{uint32(3 + rng.IntN(3))}
	}
	// Ends of the space.
	add("0.0.0.0/0", pick()...)
	add("0.0.0.0/32", pick()...)
	add("255.255.255.255/32", pick()...)
	add("255.255.255.254/31", pick()...)
	add("255.0.0.0/8", pick()...)
	add("::/0", pick()...)
	add("::/128", pick()...)
	add("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", pick()...)
	add("ffff:ffff:ffff:ffff::/64", pick()...)
	add("ffff:ffff:ffff:fffe::/63", pick()...)
	add("::ffff:0:0/96", pick()...) // the IPv4-mapped block in the v6 table
	// Nested chains ending at the same address.
	for _, chain := range [][]string{
		{"10.0.0.0/8", "10.128.0.0/9", "10.255.0.0/16", "10.255.255.0/24", "10.255.255.255/32"},
		{"2001:db8::/32", "2001:db8:8000::/33", "2001:db8:ffff:ffff::/64", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128"},
		{"2001:db8:0:0:ffff:ffff:ffff:fff0/124", "2001:db8:0:0:ffff:ffff:ffff:ffff/128", "2001:db8::/64"},
	} {
		for _, p := range chain {
			add(p, pick()...)
		}
	}
	// Bucket edges: prefixes ending at x.y.255.255 and starting at x.(y+1).0.0.
	for range 200 {
		hi := uint32(rng.IntN(1 << 16))
		edge := hi<<16 | 0xffff
		for range 3 {
			bits := 16 + rng.IntN(17)
			a := netip.AddrFrom4([4]byte{byte(edge >> 24), byte(edge >> 16), byte(edge >> 8), byte(edge)})
			out = append(out, refPrefix{netip.PrefixFrom(a, bits).Masked(), pick()})
			if n := a.Next(); n.IsValid() {
				out = append(out, refPrefix{netip.PrefixFrom(n, 16+rng.IntN(17)).Masked(), pick()})
			}
		}
		// The same at an IPv6 bucket edge (top 16 bits), crossing the carry.
		b := [16]byte{byte(hi >> 8), byte(hi), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		a6 := netip.AddrFrom16(b)
		out = append(out, refPrefix{netip.PrefixFrom(a6, 16+rng.IntN(113)).Masked(), pick()})
		if n := a6.Next(); n.IsValid() {
			out = append(out, refPrefix{netip.PrefixFrom(n, 16+rng.IntN(113)).Masked(), pick()})
		}
		// A prefix whose last address is all-ones in the low half.
		c := b
		c[8] = 0x7f
		out = append(out, refPrefix{netip.PrefixFrom(netip.AddrFrom16(c), 64+rng.IntN(65)).Masked(), pick()})
	}
	// Some short prefixes spanning many buckets.
	for range 30 {
		bits := 1 + rng.IntN(15)
		a := netip.AddrFrom4([4]byte{byte(rng.IntN(256)), byte(rng.IntN(256)), 0, 0})
		out = append(out, refPrefix{netip.PrefixFrom(a, bits).Masked(), pick()})
		var b [16]byte
		b[0], b[1] = byte(rng.IntN(256)), byte(rng.IntN(256))
		out = append(out, refPrefix{netip.PrefixFrom(netip.AddrFrom16(b), bits).Masked(), pick()})
	}
	// Repeats with different origins.
	for range 20 {
		r := out[rng.IntN(len(out))]
		out = append(out, refPrefix{r.p, pick()})
	}
	rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// mixedFile writes prefixes with combined MOAS/AS-set origins, CRLF line
// ends, comments and stray whitespace.
func mixedFile(rng *rand.Rand, prefixes []refPrefix) string {
	var b strings.Builder
	b.WriteString("# comment\r\n\r\n")
	for _, r := range prefixes {
		parts := make([]string, len(r.asns))
		for i, n := range r.asns {
			parts[i] = fmt.Sprint(n)
		}
		sep := "_"
		if rng.IntN(2) == 0 {
			sep = ","
		}
		end := "\n"
		if rng.IntN(3) == 0 {
			end = " \r\n"
		}
		fmt.Fprintf(&b, "%s\t%d\t%s%s", r.p.Addr(), r.p.Bits(), strings.Join(parts, sep), end)
	}
	return b.String()
}

// TestLongestPrefixAdversarial compares the table with the brute-force
// reference on prefixes chosen to break it: at the ends of both address
// spaces, on index-bucket edges, in nested chains that end on one address,
// across the 64-bit halves of IPv6, in the IPv4-mapped block, with repeats
// and with few distinct origin sets, written with CRLF, comments and stray
// spaces. Mapped addresses are probed too.
func TestLongestPrefixAdversarial(t *testing.T) {
	for seed := range uint64(5) {
		rng := rand.New(rand.NewPCG(seed, 99))
		prefixes := adversarialPrefixes(rng)
		tbl := parseTable(t, mixedFile(rng, prefixes))
		ref := mappedAsIPv4(prefixes)
		var probes []netip.Addr
		for _, r := range prefixes {
			first, last := r.p.Addr(), lastAddr(r.p)
			probes = append(probes, first, last)
			if p := first.Prev(); p.IsValid() {
				probes = append(probes, p)
			}
			if n := last.Next(); n.IsValid() {
				probes = append(probes, n)
			}
		}
		// Every IPv4 bucket edge, sampled, and its IPv4-mapped form.
		for hi := 0; hi < 1<<16; hi += 1 + rng.IntN(64) {
			a := netip.AddrFrom4([4]byte{byte(hi >> 8), byte(hi), 0, 0})
			probes = append(probes, a, a.Prev())
		}
		n := len(probes)
		for _, a := range probes[:n] {
			if a.Is4() {
				probes = append(probes, netip.AddrFrom16(a.As16()))
			}
		}
		for _, a := range probes {
			if !a.IsValid() {
				continue
			}
			want := refOrigins(ref, a.Unmap())
			if got := tbl.Origins(a); !slices.Equal(got, want) {
				t.Fatalf("seed %d: Origins(%s) = %v, want %v", seed, a, got, want)
			}
		}
		// Ranges minimal and strictly increasing in both families.
		checkMinimal(t, tbl.v4)
		checkMinimal(t, tbl.v6)
	}
}

func checkMinimal[K rangeKey[K]](t *testing.T, rt rangeTable[K]) {
	t.Helper()
	for i := 1; i < len(rt.starts); i++ {
		if !rt.starts[i-1].less(rt.starts[i]) {
			t.Fatalf("range %d does not start after range %d", i, i-1)
		}
		if rt.vals[i] == rt.vals[i-1] {
			t.Fatalf("ranges %d and %d share a value", i-1, i)
		}
	}
	if len(rt.vals) > 0 && rt.vals[0] == 0 {
		t.Fatal("table starts with an empty range")
	}
}
