package asn

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func parseTable(t *testing.T, files ...string) *Table {
	t.Helper()
	names := make([]string, len(files))
	readers := make([]io.Reader, len(files))
	for i, f := range files {
		names[i] = fmt.Sprintf("file%d", i)
		readers[i] = strings.NewReader(f)
	}
	tbl, err := ParseTable(names, readers)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

func gz(t testing.TB, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func origins(tbl *Table, a string) []uint32 {
	return tbl.Origins(netip.MustParseAddr(a))
}

// TestParseASNTableFormat: the RouteViews prefix2as format, IPv4 and IPv6,
// with single origins, multi-origin sets (_), AS sets (,) and both.
func TestParseASNTableFormat(t *testing.T) {
	v4 := "# a comment\n" +
		"192.0.2.0\t24\t64500\n" +
		"192.0.2.128\t25\t64502_64501\n" + // MOAS, most frequent first
		"198.51.100.0\t24\t64503,64504\n" + // AS set
		"203.0.113.0\t24\t64505_64506,64507\n" + // both
		"\n" +
		"10.1.2.3\t16\t64508\n" + // host bits set: masked
		"100.64.0.0\t10\t64509_64509\n" // a repeated origin
	v6 := "2001:db8::\t32\t64510\n" +
		"2001:db8:1::\t48\t64511_64512\n" +
		"2001:db8:1:2::\t64\t64513\n"
	tbl := parseTable(t, v4, v6)

	cases := []struct {
		addr string
		want []uint32
	}{
		{"192.0.2.1", []uint32{64500}},
		{"192.0.2.127", []uint32{64500}},
		{"192.0.2.128", []uint32{64501, 64502}},
		{"192.0.2.255", []uint32{64501, 64502}},
		{"192.0.3.0", nil},
		{"198.51.100.7", []uint32{64503, 64504}},
		{"203.0.113.9", []uint32{64505, 64506, 64507}},
		{"10.1.0.0", []uint32{64508}},
		{"10.1.255.255", []uint32{64508}},
		{"10.2.0.0", nil},
		{"100.127.255.255", []uint32{64509}},
		{"::ffff:192.0.2.1", []uint32{64500}}, // a mapped address is its IPv4 one
		{"2001:db8::1", []uint32{64510}},
		{"2001:db8:1::1", []uint32{64511, 64512}},
		{"2001:db8:1:2:ffff::1", []uint32{64513}},
		{"2001:db8:1:3::1", []uint32{64511, 64512}},
		{"2001:db9::1", nil},
		{"0.0.0.0", nil},
		{"255.255.255.255", nil},
	}
	for _, c := range cases {
		if got := origins(tbl, c.addr); !slices.Equal(got, c.want) {
			t.Errorf("Origins(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
	i := tbl.Info()
	if i.PrefixesV4 != 6 || i.PrefixesV6 != 3 || i.Skipped != 0 {
		t.Errorf("info %+v, want 6 IPv4 and 3 IPv6 prefixes, none skipped", i)
	}
}

// TestParseASNTableGzip: a compressed file is detected by its first bytes,
// and the two kinds of file mix.
func TestParseASNTableGzip(t *testing.T) {
	tbl, err := ParseTable([]string{"v4.txt", "v6"}, []io.Reader{
		bytes.NewReader(gz(t, "192.0.2.0\t24\t64500\n")),
		strings.NewReader("2001:db8::\t32\t64510\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := origins(tbl, "192.0.2.9"); !slices.Equal(got, []uint32{64500}) {
		t.Errorf("gzip file: Origins = %v", got)
	}
	if got := origins(tbl, "2001:db8::9"); !slices.Equal(got, []uint32{64510}) {
		t.Errorf("plain file: Origins = %v", got)
	}
}

// TestParseASNTableSkipsMalformedLines: a line that does not parse is
// skipped and counted; the rest of the file loads.
func TestParseASNTableSkipsMalformedLines(t *testing.T) {
	bad := []string{
		"192.0.2.0\t24",                // two fields
		"192.0.2.0\t24\t64500\textra",  // four
		"192.0.2.300\t24\t64500",       // not an address
		"fe80::1%eth0\t64\t64500",      // a zone
		"192.0.2.0\t33\t64500",         // too long for IPv4
		"2001:db8::\t129\t64500",       // too long for IPv6
		"192.0.2.0\t-1\t64500",         // negative
		"192.0.2.0\t24\tAS64500",       // not a number
		"192.0.2.0\t24\t64500__64501",  // empty member
		"192.0.2.0\t24\t_64500",        // empty member
		"192.0.2.0\t24\t64500,",        // empty member
		"192.0.2.0\t24\t4294967296",    // over 32 bits
		"192.0.2.0\t24\t{64500,64501}", // braces are not in the files
	}
	file := "198.51.100.0\t24\t64503\n" + strings.Join(bad, "\n") + "\n203.0.113.0\t24\t64505\n"
	tbl := parseTable(t, file)
	i := tbl.Info()
	if i.Skipped != len(bad) {
		t.Errorf("skipped %d lines, want %d", i.Skipped, len(bad))
	}
	if len(i.SkippedExamples) != maxSkippedExamples || !strings.HasPrefix(i.SkippedExamples[0], "file0:2: ") {
		t.Errorf("examples %q", i.SkippedExamples)
	}
	if i.PrefixesV4 != 2 || origins(tbl, "192.0.2.1") != nil {
		t.Errorf("malformed lines were loaded: %+v", i)
	}
	if !slices.Equal(origins(tbl, "203.0.113.1"), []uint32{64505}) {
		t.Error("a line after the malformed ones was not loaded")
	}
}

// TestParseASNTableRejectsEmptyAndBroken: a file with nothing that parses,
// or one that cannot be read to its end, fails the whole load.
func TestParseASNTableRejectsEmptyAndBroken(t *testing.T) {
	good := "192.0.2.0\t24\t64500\n"
	full := gz(t, good+"198.51.100.0\t24\t64501\n")
	for name, r := range map[string]io.Reader{
		"empty":          strings.NewReader(""),
		"comments only":  strings.NewReader("# nothing\n\n"),
		"all malformed":  strings.NewReader("<html>\n<body>Not found</body>\n"),
		"truncated gzip": bytes.NewReader(full[:len(full)-6]),
		"corrupt gzip":   bytes.NewReader(append([]byte{0x1f, 0x8b}, "not really"...)),
	} {
		_, err := ParseTable([]string{"ok", name}, []io.Reader{strings.NewReader(good), r})
		if err == nil {
			t.Errorf("%s: loaded", name)
			continue
		}
		if !strings.Contains(err.Error(), name) {
			t.Errorf("%s: error %q does not name the file", name, err)
		}
		if strings.Contains(name, "malformed") || strings.Contains(name, "empty") || strings.Contains(name, "comments") {
			if !errors.Is(err, ErrFileEmpty) {
				t.Errorf("%s: error %v, want ErrFileEmpty", name, err)
			}
		}
	}
}

// refPrefix is a prefix for the brute-force reference.
type refPrefix struct {
	p    netip.Prefix
	asns []uint32
}

// refOrigins is the longest-prefix match done the slow way: the most
// specific prefix containing a, its origins merged with any repeat of it.
func refOrigins(prefixes []refPrefix, a netip.Addr) []uint32 {
	best := -1
	var out []uint32
	for _, r := range prefixes {
		if r.p.Addr().Is4() != a.Is4() || !r.p.Contains(a) || r.p.Bits() < best {
			continue
		}
		if r.p.Bits() > best {
			best, out = r.p.Bits(), nil
		}
		out = append(out, r.asns...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// randomPrefixes makes n prefixes inside base, many of them nested, with
// lengths from base's to maxBits.
func randomPrefixes(rng *rand.Rand, base netip.Prefix, maxBits, n int) []refPrefix {
	out := make([]refPrefix, 0, n)
	for range n {
		bits := base.Bits() + rng.IntN(maxBits-base.Bits()+1)
		b := base.Addr().AsSlice()
		for i := base.Bits(); i < len(b)*8; i++ {
			if rng.IntN(2) == 1 {
				b[i/8] |= 0x80 >> (i % 8)
			}
		}
		a, _ := netip.AddrFromSlice(b)
		asns := []uint32{uint32(1 + rng.IntN(40))}
		if rng.IntN(8) == 0 {
			asns = append(asns, uint32(1+rng.IntN(40)))
		}
		out = append(out, refPrefix{netip.PrefixFrom(a, bits).Masked(), asns})
	}
	return out
}

func prefixFile(prefixes []refPrefix) string {
	var b strings.Builder
	for _, r := range prefixes {
		parts := make([]string, len(r.asns))
		for i, n := range r.asns {
			parts[i] = fmt.Sprint(n)
		}
		fmt.Fprintf(&b, "%s\t%d\t%s\n", r.p.Addr(), r.p.Bits(), strings.Join(parts, "_"))
	}
	return b.String()
}

// probeAddrs are the addresses worth asking about: every prefix's first and
// last address and their neighbours, plus random ones.
func probeAddrs(rng *rand.Rand, prefixes []refPrefix, base netip.Prefix, n int) []netip.Addr {
	var out []netip.Addr
	for _, r := range prefixes {
		first := r.p.Addr()
		last := lastAddr(r.p)
		out = append(out, first, last)
		if p := first.Prev(); p.IsValid() {
			out = append(out, p)
		}
		if nx := last.Next(); nx.IsValid() {
			out = append(out, nx)
		}
	}
	for range n {
		out = append(out, randomPrefixes(rng, base, base.Addr().BitLen(), 1)[0].p.Addr())
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// TestLongestPrefixMatchesBruteForce compares the flattened table with a
// brute-force longest-prefix match on random, densely nested prefixes,
// IPv4 and IPv6, including prefixes at the very ends of the address space.
func TestLongestPrefixMatchesBruteForce(t *testing.T) {
	cases := []struct {
		base    netip.Prefix
		maxBits int
	}{
		{netip.MustParsePrefix("10.0.0.0/12"), 32},
		{netip.MustParsePrefix("0.0.0.0/0"), 8},
		{netip.MustParsePrefix("255.255.0.0/16"), 32},
		{netip.MustParsePrefix("2001:db8::/32"), 128},
		{netip.MustParsePrefix("2001:db8::/56"), 72}, // across the 64-bit halves
		{netip.MustParsePrefix("::/0"), 8},
		{netip.MustParsePrefix("ffff:ffff:ffff:ffff::/64"), 128},
	}
	for seed := range uint64(20) {
		for _, c := range cases {
			rng := rand.New(rand.NewPCG(seed, 0))
			prefixes := randomPrefixes(rng, c.base, c.maxBits, 300)
			if seed%5 == 0 {
				// A covering prefix of the whole space, and repeats.
				prefixes = append(prefixes, refPrefix{netip.PrefixFrom(c.base.Addr(), 0).Masked(), []uint32{99}})
				prefixes = append(prefixes, prefixes[0], refPrefix{prefixes[1].p, []uint32{98}})
			}
			tbl := parseTable(t, prefixFile(prefixes))
			for _, a := range probeAddrs(rng, prefixes, c.base, 300) {
				want := refOrigins(prefixes, a)
				if got := tbl.Origins(a); !slices.Equal(got, want) {
					t.Fatalf("seed %d base %s: Origins(%s) = %v, want %v", seed, c.base, a, got, want)
				}
			}
		}
	}
}

// TestRangesAreMinimal: ranges start in strictly increasing order and
// neighbouring ranges never share a value, so the table is no bigger than it
// needs to be.
func TestRangesAreMinimal(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 0))
	tbl := parseTable(t, prefixFile(randomPrefixes(rng, netip.MustParsePrefix("10.0.0.0/16"), 32, 2000)))
	for i := 1; i < len(tbl.v4.starts); i++ {
		if tbl.v4.starts[i] <= tbl.v4.starts[i-1] {
			t.Fatalf("range %d starts at %d, not after range %d at %d", i, tbl.v4.starts[i], i-1, tbl.v4.starts[i-1])
		}
	}
	v := tbl.v4.vals
	for i := 1; i < len(v); i++ {
		if v[i] == v[i-1] {
			t.Fatalf("ranges %d and %d share origin set %d", i-1, i, v[i])
		}
	}
	if len(v) > 0 && v[0] == 0 {
		t.Error("the table starts with an empty range")
	}
}

func TestParseASN(t *testing.T) {
	for in, want := range map[string]uint32{"AS64500": 64500, "as1": 1, "64500": 64500, "4294967295": 4294967295} {
		if got, err := ParseASN(in); err != nil || got != want {
			t.Errorf("ParseASN(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "AS", "AS0", "0", "ASX", "64500.1", "-1", "4294967296", "AS 1"} {
		if _, err := ParseASN(in); err == nil {
			t.Errorf("ParseASN(%q) accepted", in)
		}
	}
}

// writeDataFile writes data to path with modification time mtime.
func writeDataFile(t *testing.T, path string, data []byte, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

// TestASNLoaderReloadsOnlyChanges: an unchanged file is not reread, a
// touched one with the same contents is not rebuilt, a changed one is, and
// a load that fails keeps the table loaded before.
func TestASNLoaderReloadsOnlyChanges(t *testing.T) {
	dir := t.TempDir()
	v4, v6 := filepath.Join(dir, "v4.gz"), filepath.Join(dir, "v6")
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	writeDataFile(t, v4, gz(t, "192.0.2.0\t24\t64500\n"), t0)
	writeDataFile(t, v6, []byte("2001:db8::\t32\t64510\n"), t0)
	clock := t0.Add(time.Hour)
	l := &Loader{Now: func() time.Time { return clock }}
	paths := []string{v4, v6}

	first, err := l.Load(paths)
	if err != nil {
		t.Fatal(err)
	}
	if first.Info().LoadedAt != clock || !first.Info().OldestData().Equal(t0) || len(first.Info().Files) != 2 {
		t.Errorf("info %+v", first.Info())
	}

	if again, err := l.Load(paths); err != nil || again != first {
		t.Errorf("unchanged files were reloaded (%v)", err)
	}

	// Touched, same contents: same table.
	writeDataFile(t, v6, []byte("2001:db8::\t32\t64510\n"), t0.Add(time.Minute))
	if again, err := l.Load(paths); err != nil || again != first {
		t.Errorf("a touched but unchanged file was rebuilt (%v)", err)
	}

	// Changed, same size and modification time: still not reread. That is
	// the cost of not hashing on every reconfig.
	writeDataFile(t, v6, []byte("2001:db8::\t32\t64511\n"), t0.Add(time.Minute))
	if again, _ := l.Load(paths); again != first {
		t.Error("a file with the same size and time was reread")
	}

	// Changed: rebuilt.
	writeDataFile(t, v6, []byte("2001:db8::\t32\t64512\n"), t0.Add(2*time.Minute))
	second, err := l.Load(paths)
	if err != nil || second == first || !slices.Equal(origins(second, "2001:db8::1"), []uint32{64512}) {
		t.Fatalf("a changed file was not reloaded (%v)", err)
	}

	// Failing loads keep the last good table.
	full := gz(t, "192.0.2.0\t24\t64500\n198.51.100.0\t24\t64501\n")
	for name, write := range map[string]func(){
		"missing":   func() { _ = os.Remove(v4) },
		"empty":     func() { writeDataFile(t, v4, nil, t0.Add(3*time.Minute)) },
		"truncated": func() { writeDataFile(t, v4, full[:len(full)/2], t0.Add(4*time.Minute)) },
		"garbage":   func() { writeDataFile(t, v4, []byte("<html>error</html>\n"), t0.Add(5*time.Minute)) },
	} {
		write()
		got, err := l.Load(paths)
		if err == nil || got != second {
			t.Errorf("%s: Load = %p, %v; want the previous table and an error", name, got, err)
		}
		if l.Table() != second {
			t.Errorf("%s: the loader dropped its table", name)
		}
	}
	// Different files that fail keep it too.
	if got, err := l.Load([]string{filepath.Join(dir, "nope")}); err == nil || got != second {
		t.Errorf("a failing new file list: Load = %p, %v", got, err)
	}
	// And a fixed file loads again.
	writeDataFile(t, v4, full, t0.Add(6*time.Minute))
	third, err := l.Load(paths)
	if err != nil || third == second || !slices.Equal(origins(third, "198.51.100.1"), []uint32{64501}) {
		t.Errorf("the repaired file was not loaded (%v)", err)
	}
}

func TestLoadASNTableNoFiles(t *testing.T) {
	if tbl, err := LoadTable(); err == nil || tbl != nil {
		t.Errorf("LoadTable() = %v, %v", tbl, err)
	}
}

// TestParseASNTableEdges: CRLF, extra spaces, combined origin syntax, the
// largest AS number, concatenated gzip members, IPv4-mapped prefixes, and
// what is refused: signs, asdot, and a line longer than 1 MiB, which fails
// the whole file.
func TestParseASNTableEdges(t *testing.T) {
	tbl := parseTable(t, "10.0.0.0\t8\t10_20_30_32,54\r\n"+
		"11.0.0.0\t8\t4294967295\r\n"+
		"12.0.0.0\t8\t1.2\n"+ // asdot
		"13.0.0.0\t8\t+5\n"+ // a signed origin
		"14.0.0.0\t+8\t5\n"+ // a signed length
		"16.0.0.0\t08x\t5\n"+ // not a number
		"010.0.0.0\t8\t5\n"+ // a leading zero
		"1.2.3\t8\t5\n"+ // three parts
		"1.2.3.4.\t8\t5\n"+ // a trailing dot
		"   15.0.0.0   8   6   \n"+
		"::ffff:192.0.2.0\t120\t64496\n"+ // IPv4-mapped: 192.0.2.0/24
		"::\t80\t64497\n"+ // covers the mapped block, but is IPv6
		"::ffff:0:0\t96\t64999\n"+ // IPv4-mapped, but all of IPv4: skipped
		"::ffff:20.0.0.0\t104\t64998\n"+ // IPv4-mapped /8: 20.0.0.0/8
		"17.0.0.0\t4294967320\t5\n") // a length that wraps to 24 in 32 bits
	for addr, want := range map[string][]uint32{
		"10.1.1.1":         {10, 20, 30, 32, 54},
		"11.1.1.1":         {4294967295},
		"15.1.1.1":         {6},
		"192.0.2.1":        {64496},
		"::ffff:192.0.2.1": {64496},
		"::1":              {64497},
		"14.0.0.1":         nil,
		"12.0.0.1":         nil,
		"8.0.0.1":          nil,
		"20.1.1.1":         {64998},
		"17.0.0.1":         nil,
	} {
		if got := origins(tbl, addr); !slices.Equal(got, want) {
			t.Errorf("Origins(%s) = %v, want %v", addr, got, want)
		}
	}
	if i := tbl.Info(); i.Skipped != 9 {
		t.Errorf("skipped %d lines, want 9: %q", i.Skipped, i.SkippedExamples)
	}

	data := append(gz(t, "10.0.0.0\t8\t1\n"), gz(t, "11.0.0.0\t8\t2\n")...)
	both, err := ParseTable([]string{"f"}, []io.Reader{bytes.NewReader(data)})
	if err != nil || both.Info().PrefixesV4 != 2 {
		t.Errorf("concatenated gzip members: %v", err)
	}

	huge := "10.0.0.0\t8\t1\n" + strings.Repeat("x", 2<<20) + "\n11.0.0.0\t8\t2\n"
	if _, err := ParseTable([]string{"f"}, []io.Reader{strings.NewReader(huge)}); err == nil {
		t.Error("a line over 1 MiB was skipped rather than failing the file")
	}
}

// TestInfoIsACopy: changing what Info returns does not change the table.
func TestInfoIsACopy(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	writeDataFile(t, file, []byte("192.0.2.0\t24\t1\nbad\n"), time.Unix(1, 0))
	tbl, err := LoadTable(file)
	if err != nil {
		t.Fatal(err)
	}
	i := tbl.Info()
	i.Files[0].Path = "changed"
	i.SkippedExamples[0] = "changed"
	if j := tbl.Info(); j.Files[0].Path != file || j.SkippedExamples[0] == "changed" {
		t.Error("Info returned the table's own slices")
	}
}

// TestASNLoaderReset: after Reset a failing load has nothing to fall back on.
func TestASNLoaderReset(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	writeDataFile(t, file, []byte("192.0.2.0\t24\t1\n"), time.Unix(1, 0))
	var l Loader
	if _, err := l.Load([]string{file}); err != nil {
		t.Fatal(err)
	}
	l.Reset()
	if l.Table() != nil {
		t.Error("Reset kept the table")
	}
	if got, err := l.Load([]string{file + ".missing"}); err == nil || got != nil {
		t.Errorf("after Reset a failing Load returned %p, %v", got, err)
	}
	if got, err := l.Load([]string{file}); err != nil || got == nil {
		t.Errorf("after Reset the same files did not load: %v", err)
	}
}

// TestChunkedKeepsEveryValue: values added across many chunks come back in
// order, and all empties the collection.
func TestChunkedKeepsEveryValue(t *testing.T) {
	var c chunked[int]
	n := 3*chunkSize + 7
	for i := range n {
		c.add(i)
	}
	got := c.all()
	if len(got) != n {
		t.Fatalf("got %d values, want %d", len(got), n)
	}
	for i, v := range got {
		if v != i {
			t.Fatalf("value %d is %d", i, v)
		}
	}
	if len(c.all()) != 0 {
		t.Error("all did not empty the collection")
	}
}

// refOriginsWithin is OriginsWithin done the slow way: the origins of every
// address of q where the longest match can change -- q's first address, and
// each prefix's first address and the one after its last that fall in q.
func refOriginsWithin(prefixes []refPrefix, q netip.Prefix) []uint32 {
	points := []netip.Addr{q.Addr()}
	for _, r := range prefixes {
		if r.p.Addr().Is4() != q.Addr().Is4() {
			continue
		}
		points = append(points, r.p.Addr())
		if n := lastAddr(r.p).Next(); n.IsValid() {
			points = append(points, n)
		}
	}
	var out []uint32
	for _, a := range points {
		if q.Contains(a) {
			out = append(out, refOrigins(prefixes, a)...)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

// TestOriginsWithinMatchesBruteForce: the origins of a prefix are those of
// every part of it, on random nested prefixes, asked about prefixes of every
// length (the table's own among them).
func TestOriginsWithinMatchesBruteForce(t *testing.T) {
	for seed := range uint64(10) {
		for _, c := range []struct {
			base    netip.Prefix
			maxBits int
		}{
			{netip.MustParsePrefix("10.0.0.0/12"), 32},
			{netip.MustParsePrefix("0.0.0.0/0"), 8},
			{netip.MustParsePrefix("2001:db8::/32"), 128},
			{netip.MustParsePrefix("2001:db8::/56"), 72},
		} {
			rng := rand.New(rand.NewPCG(seed, 1))
			prefixes := randomPrefixes(rng, c.base, c.maxBits, 200)
			tbl := parseTable(t, prefixFile(prefixes))
			queries := []netip.Prefix{c.base}
			for _, r := range prefixes[:50] {
				queries = append(queries, r.p)
			}
			for _, r := range randomPrefixes(rng, c.base, c.base.Addr().BitLen(), 100) {
				queries = append(queries, r.p)
			}
			for _, q := range queries {
				if got, want := tbl.OriginsWithin(q), refOriginsWithin(prefixes, q); !slices.Equal(got, want) {
					t.Fatalf("seed %d: OriginsWithin(%s) = %v, want %v", seed, q, got, want)
				}
			}
		}
	}
	tbl := parseTable(t, "192.0.2.0\t25\t64496\n192.0.2.128\t25\t64497\n198.51.100.255\t32\t64499\n")
	for q, want := range map[string][]uint32{
		"192.0.2.0/24":         {64496, 64497},
		"198.51.100.0/24":      {64499}, // a range starting at the prefix's last address
		"198.51.100.255/32":    {64499},
		"::ffff:192.0.2.0/120": {64496, 64497},
		"192.0.2.0/26":         {64496},
		"198.51.101.0/24":      nil,
		"192.0.2.77/24":        {64496, 64497}, // not masked: the /24 it names
	} {
		if got := tbl.OriginsWithin(netip.MustParsePrefix(q)); !slices.Equal(got, want) {
			t.Errorf("OriginsWithin(%s) = %v, want %v", q, got, want)
		}
	}
	var none *Table
	if none.OriginsWithin(netip.MustParsePrefix("192.0.2.0/24")) != nil || tbl.OriginsWithin(netip.Prefix{}) != nil {
		t.Error("a nil table or an invalid prefix has origins")
	}
}
