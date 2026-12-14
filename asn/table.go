// Package asn maps IP addresses to the autonomous systems that originate
// them and names the organizations that hold those, from CAIDA's datasets:
// the RouteViews prefix-to-AS files (Table, Loader) and the AS
// Organizations file (OrgTable, OrgLoader). A Downloader fetches both and
// keeps them current, politely. It depends on nothing but the standard
// library.
package asn

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Table maps addresses to the autonomous systems that originate them, as
// read from RouteViews prefix-to-AS files (CAIDA's routeviews-prefix2as and
// routeviews6-prefix2as datasets). It is immutable once built and safe for
// concurrent use.
//
// Each line of such a file is one prefix, tab-separated:
//
//	<address>	<prefix length>	<origin>
//
// The origin is one AS number, a multi-origin set whose members are joined
// by "_" (the prefix is announced by each of them), or an AS set whose
// members are joined by "," (the origin of an aggregated route); the two can
// be combined. Every AS number in the field is an origin of the prefix.
//
// An address's origins are those of the longest prefix containing it.
type Table struct {
	v4 rangeTable[v4key]
	v6 rangeTable[v6key]
	// Origin set i is setASN[setOff[i]:setOff[i+1]], sorted and without
	// repeats. Set 0 is empty: the value of an address no prefix covers.
	setOff []uint32
	setASN []uint32

	info TableInfo
}

// TableInfo describes a loaded Table.
type TableInfo struct {
	// Files are the files the table was read from.
	Files []File
	// PrefixesV4 and PrefixesV6 count the distinct prefixes read.
	PrefixesV4, PrefixesV6 int
	// Ranges counts the address ranges the prefixes flatten into: what a
	// lookup searches.
	Ranges int
	// OriginSets counts the distinct origin sets.
	OriginSets int
	// Skipped counts the lines that did not parse and were left out;
	// SkippedExamples quotes the first few, as "file:line: why".
	Skipped         int
	SkippedExamples []string
	// LoadedAt is when the table was built and LoadTime how long it took.
	LoadedAt time.Time
	LoadTime time.Duration
}

// File is one file a table was read from.
type File struct {
	Path    string
	Size    int64
	ModTime time.Time
	// SHA256 is the file's SHA-256 as read, in hex.
	SHA256 string
}

// OldestData is the modification time of the table's oldest file: how
// stale the data may be.
func (i TableInfo) OldestData() time.Time {
	var t time.Time
	for _, f := range i.Files {
		if t.IsZero() || f.ModTime.Before(t) {
			t = f.ModTime
		}
	}
	return t
}

// Info describes the table. The slices in it are copies.
func (t *Table) Info() TableInfo {
	if t == nil {
		return TableInfo{}
	}
	i := t.info
	i.Files = slices.Clone(i.Files)
	i.SkippedExamples = slices.Clone(i.SkippedExamples)
	return i
}

// Origins returns the AS numbers that originate the most specific prefix
// containing a, in ascending order, or nil if no prefix in the table
// contains it. The caller must not modify the result.
func (t *Table) Origins(a netip.Addr) []uint32 {
	if t == nil {
		return nil
	}
	return t.set(t.setOf(a))
}

// OriginsWithin returns the AS numbers that originate any address in p --
// the union of the origin sets of every part of it, ascending -- or nil if
// no prefix in the table covers any of it. An IPv4-mapped IPv6 prefix of at
// least /96 is the IPv4 prefix it maps. The result is the caller's.
func (t *Table) OriginsWithin(p netip.Prefix) []uint32 {
	if t == nil || !p.IsValid() {
		return nil
	}
	p = p.Masked()
	a, bits := p.Addr().WithZone(""), p.Bits()
	if a.Is4In6() && bits >= 96 {
		a, bits = a.Unmap(), bits-96
	}
	var sets []uint32
	if a.Is4() {
		start := v4keyOf(a)
		sets = t.v4.within(start, start|v4key(hostMask32(bits)))
	} else {
		start := v6keyOf(a)
		mhi, mlo := hostMask128(bits)
		sets = t.v6.within(start, v6key{start.hi | mhi, start.lo | mlo})
	}
	var out []uint32
	for _, i := range sets {
		out = append(out, t.set(i)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// set returns origin set i.
func (t *Table) set(i uint32) []uint32 {
	s := t.setASN[t.setOff[i]:t.setOff[i+1]:t.setOff[i+1]]
	if len(s) == 0 {
		return nil
	}
	return s
}

// numSets is how many origin sets there are, the empty one included.
func (t *Table) numSets() int { return len(t.setOff) - 1 }

// OriginSets is how many distinct non-empty origin sets the table has, as
// TableInfo.OriginSets counts them. OriginSetOf returns an index from 0
// (the empty set: no prefix covers the address) to OriginSets, inclusive.
// A caller that maps each set to something (a class, say) once can then
// look addresses up by index without comparing sets.
func (t *Table) OriginSets() int {
	if t == nil {
		return 0
	}
	return t.numSets() - 1
}

// OriginSet returns origin set i, as Origins does; nil for the empty set
// (index 0) and for an index past OriginSets. The caller must not modify
// the result.
func (t *Table) OriginSet(i uint32) []uint32 {
	if t == nil || int(i) >= t.numSets() {
		return nil
	}
	return t.set(i)
}

// OriginSetOf returns the index of a's origin set, 0 if no prefix in the
// table contains a.
func (t *Table) OriginSetOf(a netip.Addr) uint32 {
	if t == nil {
		return 0
	}
	return t.setOf(a)
}

// setOf returns the index in t.sets of a's origin set, 0 for none.
func (t *Table) setOf(a netip.Addr) uint32 {
	a = a.Unmap()
	switch {
	case a.Is4():
		return t.v4.lookup(v4keyOf(a))
	case a.Is6():
		return t.v6.lookup(v6keyOf(a))
	}
	return 0
}

// OriginText renders an origin set for a log line: "AS64500,AS64501".
func OriginText(asns []uint32) string {
	if len(asns) == 0 {
		return ""
	}
	parts := make([]string, len(asns))
	for i, n := range asns {
		parts[i] = "AS" + strconv.FormatUint(uint64(n), 10)
	}
	return strings.Join(parts, ",")
}

// The range table. Prefixes nest or are disjoint, so a table of them
// flattens into non-overlapping ranges, each taking the origins of the most
// specific prefix covering it. starts[i] begins range i, which runs to
// starts[i+1]-1 (the last to the end of the address space) and has origin
// set vals[i]; addresses before starts[0] have none. Neighbouring ranges
// never share a value. A lookup is a binary search over starts, narrowed
// first by an index on the address's top 16 bits.

// rangeKey is an address as an unsigned integer.
type rangeKey[K any] interface {
	comparable
	less(K) bool
	// succ is the next address; ok is false at the end of the space.
	succ() (next K, ok bool)
	// bucket is the address's top 16 bits.
	bucket() int
}

type v4key uint32

func (a v4key) less(b v4key) bool { return a < b }
func (a v4key) succ() (v4key, bool) {
	return a + 1, a != math.MaxUint32
}
func (a v4key) bucket() int { return int(a >> 16) }

func v4keyOf(a netip.Addr) v4key {
	b := a.As4()
	return v4key(binary.BigEndian.Uint32(b[:]))
}

type v6key struct{ hi, lo uint64 }

func (a v6key) less(b v6key) bool { return a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo) }
func (a v6key) succ() (v6key, bool) {
	if a.lo != math.MaxUint64 {
		return v6key{a.hi, a.lo + 1}, true
	}
	return v6key{a.hi + 1, 0}, a.hi != math.MaxUint64
}
func (a v6key) bucket() int { return int(a.hi >> 48) }

func v6keyOf(a netip.Addr) v6key {
	b := a.As16()
	return v6key{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

// span is one prefix: its first and last address, its length, and its
// origin set.
type span[K rangeKey[K]] struct {
	start, end K
	set        uint32
	bits       uint8
}

type rangeTable[K rangeKey[K]] struct {
	starts []K
	vals   []uint32
	// index[b] is the number of ranges starting before bucket b: those of
	// bucket b are starts[index[b]:index[b+1]].
	index []uint32
}

// indexBuckets is the number of index entries: one per value of an
// address's top 16 bits.
const indexBuckets = 1 << 16

// within returns the origin sets of the ranges that hold any key from lo
// to hi, inclusive, the empty set left out.
func (t *rangeTable[K]) within(lo, hi K) []uint32 {
	var out []uint32
	if v := t.lookup(lo); v != 0 {
		out = append(out, v)
	}
	if len(t.starts) == 0 {
		return out
	}
	// The ranges that start after lo and no later than hi.
	i, _ := slices.BinarySearchFunc(t.starts, lo, func(s, k K) int {
		if s.less(k) || s == k {
			return -1
		}
		return 1
	})
	for ; i < len(t.starts) && !hi.less(t.starts[i]); i++ {
		if v := t.vals[i]; v != 0 && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// lookup returns the origin set of the range containing k.
func (t *rangeTable[K]) lookup(k K) uint32 {
	if len(t.starts) == 0 {
		return 0
	}
	// The first range starting after k; k is in the one before it. Every
	// range before k's bucket starts before k, and every one after it
	// starts after k.
	b := k.bucket()
	lo, hi := int(t.index[b]), int(t.index[b+1])
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if k.less(t.starts[m]) {
			hi = m
		} else {
			lo = m + 1
		}
	}
	if lo == 0 {
		return 0
	}
	return t.vals[lo-1]
}

// buildRanges flattens spans, which are sorted by start and then by length
// with no two alike, into a range table.
func buildRanges[K rangeKey[K]](spans []span[K]) rangeTable[K] {
	var t rangeTable[K]
	// Each prefix starts at most one range and ends at most one.
	t.starts = make([]K, 0, 2*len(spans))
	t.vals = make([]uint32, 0, cap(t.starts))
	emit := func(pos K, v uint32) {
		n := len(t.starts)
		if n > 0 && t.starts[n-1] == pos {
			// A range that ends where it began: the new value replaces it.
			t.vals[n-1] = v
			if (n > 1 && t.vals[n-2] == v) || (n == 1 && v == 0) {
				t.starts, t.vals = t.starts[:n-1], t.vals[:n-1]
			}
			return
		}
		if (n > 0 && t.vals[n-1] == v) || (n == 0 && v == 0) {
			return
		}
		t.starts = append(t.starts, pos)
		t.vals = append(t.vals, v)
	}
	// stack holds the prefixes containing the current position, outermost
	// first.
	var stack []span[K]
	pop := func() {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		next, ok := top.end.succ()
		if !ok {
			return
		}
		var v uint32
		if len(stack) > 0 {
			v = stack[len(stack)-1].set
		}
		emit(next, v)
	}
	for _, s := range spans {
		for len(stack) > 0 && stack[len(stack)-1].end.less(s.start) {
			pop()
		}
		emit(s.start, s.set)
		stack = append(stack, s)
	}
	for len(stack) > 0 {
		pop()
	}
	// Copies, to give back the room reserved above.
	t.starts = slices.Clone(t.starts)
	t.vals = slices.Clone(t.vals)
	if len(t.starts) > 0 {
		t.index = make([]uint32, indexBuckets+1)
		i := 0
		for b := range indexBuckets + 1 {
			for i < len(t.starts) && t.starts[i].bucket() < b {
				i++
			}
			t.index[b] = uint32(i)
		}
	}
	return t
}

// sortSpans orders spans by start, then shortest prefix first, and merges
// repeats of one prefix into the union of their origins.
func sortSpans[K rangeKey[K]](spans []span[K], sets *setInterner) []span[K] {
	slices.SortFunc(spans, func(a, b span[K]) int {
		switch {
		case a.start.less(b.start):
			return -1
		case b.start.less(a.start):
			return 1
		}
		return int(a.bits) - int(b.bits)
	})
	out := spans[:0]
	for _, s := range spans {
		if n := len(out); n > 0 && out[n-1].start == s.start && out[n-1].bits == s.bits {
			out[n-1].set = sets.union(out[n-1].set, s.set)
			continue
		}
		out = append(out, s)
	}
	return out
}

// setInterner gives each distinct origin set one index.
type setInterner struct {
	sets  [][]uint32
	index map[string]uint32
	key   []byte
}

func newSetInterner() *setInterner {
	return &setInterner{sets: [][]uint32{nil}, index: map[string]uint32{}}
}

// intern returns the index of asns, which it sorts in place.
func (s *setInterner) intern(asns []uint32) uint32 {
	slices.Sort(asns)
	asns = slices.Compact(asns)
	s.key = s.key[:0]
	for _, n := range asns {
		s.key = binary.BigEndian.AppendUint32(s.key, n)
	}
	if i, ok := s.index[string(s.key)]; ok {
		return i
	}
	i := uint32(len(s.sets))
	s.sets = append(s.sets, slices.Clone(asns))
	s.index[string(s.key)] = i
	return i
}

func (s *setInterner) union(a, b uint32) uint32 {
	if a == b {
		return a
	}
	return s.intern(append(slices.Clone(s.sets[a]), s.sets[b]...))
}

// maxSkippedExamples bounds the malformed lines quoted in TableInfo.
const maxSkippedExamples = 5

// asnBuilder accumulates prefixes from one or more files.
type asnBuilder struct {
	sets    *setInterner
	v4      chunked[span[v4key]]
	v6      chunked[span[v6key]]
	origins []uint32 // scratch
	skipped int
	samples []string
}

func newASNBuilder() *asnBuilder {
	return &asnBuilder{sets: newSetInterner()}
}

// read adds the prefixes in r, gzip-compressed or not, to b. name labels
// r in messages. It returns how many prefixes it added. A line that does
// not parse is counted and skipped; a read error fails.
func (b *asnBuilder) read(name string, r io.Reader) (int, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
		defer func() { _ = zr.Close() }()
		br = bufio.NewReaderSize(zr, 64<<10)
	}
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	added, lineNo := 0, 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if err := b.addLine(line); err != nil {
			b.skipped++
			if len(b.samples) < maxSkippedExamples {
				b.samples = append(b.samples, fmt.Sprintf("%s:%d: %v", name, lineNo, err))
			}
			continue
		}
		added++
	}
	if err := sc.Err(); err != nil {
		return added, fmt.Errorf("%s: line %d: %w", name, lineNo+1, err)
	}
	return added, nil
}

// addLine parses one "<address> <length> <origin>" line. It allocates
// nothing for an IPv4 line with an origin set already seen.
func (b *asnBuilder) addLine(line []byte) error {
	var f [3][]byte
	n := 0
	for rest := line; len(rest) > 0; {
		i := bytes.IndexAny(rest, " \t")
		if i != 0 {
			if n == len(f) {
				return fmt.Errorf("want 3 fields (address, prefix length, origin), found more")
			}
			if i < 0 {
				f[n], rest = rest, nil
			} else {
				f[n], rest = rest[:i], rest[i+1:]
			}
			n++
			continue
		}
		rest = rest[1:]
	}
	if n != len(f) {
		return fmt.Errorf("want 3 fields (address, prefix length, origin), found %d", n)
	}
	addr, ok := parseAddrBytes(f[0])
	if !ok {
		return fmt.Errorf("%q is not an IP address", f[0])
	}
	bits64, ok := parseDecimal(f[1])
	if !ok || bits64 > uint64(addr.BitLen()) {
		return fmt.Errorf("%q is not a prefix length for %s", f[1], addr)
	}
	bits := int(bits64)
	// An IPv4-mapped IPv6 prefix is the IPv4 prefix it maps: an address is
	// looked up as IPv4 whichever way it is written. One wider than an IPv4
	// /8 is not a route anyone announces, and would give its origins most of
	// the IPv4 space, so it is skipped.
	if addr.Is4In6() && bits >= 96 {
		if bits < 96+minMappedBits {
			return fmt.Errorf("an IPv4-mapped prefix wider than /%d", 96+minMappedBits)
		}
		addr, bits = addr.Unmap(), bits-96
	}
	b.origins = b.origins[:0]
	rest := f[2]
	for {
		i := bytes.IndexAny(rest, "_,")
		part := rest
		if i >= 0 {
			part = rest[:i]
		}
		n, ok := parseDecimal(part)
		if !ok || n > math.MaxUint32 {
			return fmt.Errorf("origin %q is not a list of AS numbers", f[2])
		}
		b.origins = append(b.origins, uint32(n))
		if i < 0 {
			break
		}
		rest = rest[i+1:]
	}
	set := b.sets.intern(b.origins)
	if addr.Is4() {
		start := v4keyOf(addr) &^ v4key(hostMask32(bits))
		end := start | v4key(hostMask32(bits))
		b.v4.add(span[v4key]{start: start, end: end, bits: uint8(bits), set: set})
		return nil
	}
	k := v6keyOf(addr)
	mhi, mlo := hostMask128(bits)
	start := v6key{k.hi &^ mhi, k.lo &^ mlo}
	b.v6.add(span[v6key]{start: start, end: v6key{start.hi | mhi, start.lo | mlo}, bits: uint8(bits), set: set})
	return nil
}

// parseDecimal reads an unsigned decimal number of up to ten digits: no
// sign, no spaces, nothing else.
func parseDecimal(b []byte) (uint64, bool) {
	if len(b) == 0 || len(b) > 10 {
		return 0, false
	}
	var n uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
	}
	return n, true
}

// parseAddrBytes reads an IP address without a zone. Dotted-quad IPv4, the
// bulk of the files, is parsed in place; anything else goes to
// netip.ParseAddr.
func parseAddrBytes(b []byte) (netip.Addr, bool) {
	if bytes.IndexByte(b, ':') < 0 {
		var a [4]byte
		part := 0
		for i := 0; i < 4; i++ {
			j := bytes.IndexByte(b[part:], '.')
			if (j < 0) != (i == 3) {
				return netip.Addr{}, false
			}
			field := b[part:]
			if j >= 0 {
				field = b[part : part+j]
			}
			n, ok := parseDecimal(field)
			if !ok || n > 255 || len(field) > 3 || (len(field) > 1 && field[0] == '0') {
				return netip.Addr{}, false
			}
			a[i] = byte(n)
			part += j + 1
		}
		return netip.AddrFrom4(a), true
	}
	if bytes.IndexByte(b, '%') >= 0 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(string(b))
	return a, err == nil
}

// chunked collects values in fixed-size chunks, so that a million of them
// are copied once, into a slice of the right size, rather than every time
// a growing slice outgrows its array.
type chunked[T any] struct {
	chunks [][]T
	n      int
}

const chunkSize = 1 << 16

func (c *chunked[T]) add(v T) {
	if k := len(c.chunks); k == 0 || len(c.chunks[k-1]) == chunkSize {
		c.chunks = append(c.chunks, make([]T, 0, chunkSize))
	}
	k := len(c.chunks) - 1
	c.chunks[k] = append(c.chunks[k], v)
	c.n++
}

// all returns every value added, in order, and empties c.
func (c *chunked[T]) all() []T {
	out := make([]T, 0, c.n)
	for _, ch := range c.chunks {
		out = append(out, ch...)
	}
	c.chunks, c.n = nil, 0
	return out
}

// minMappedBits is the shortest IPv4 prefix an IPv4-mapped IPv6 prefix may
// map to.
const minMappedBits = 8

func hostMask32(bits int) uint32 {
	if bits >= 32 {
		return 0
	}
	return math.MaxUint32 >> bits
}

func hostMask128(bits int) (hi, lo uint64) {
	switch {
	case bits >= 128:
		return 0, 0
	case bits >= 64:
		return 0, math.MaxUint64 >> (bits - 64)
	case bits == 0:
		return math.MaxUint64, math.MaxUint64
	}
	return math.MaxUint64 >> bits, math.MaxUint64
}

// build makes the table.
func (b *asnBuilder) build() *Table {
	v4 := sortSpans(b.v4.all(), b.sets)
	v6 := sortSpans(b.v6.all(), b.sets)
	t := &Table{
		v4:     buildRanges(v4),
		v6:     buildRanges(v6),
		setOff: make([]uint32, 0, len(b.sets.sets)+1),
	}
	n := 0
	for _, set := range b.sets.sets {
		n += len(set)
	}
	t.setASN = make([]uint32, 0, n)
	for _, set := range b.sets.sets {
		t.setOff = append(t.setOff, uint32(len(t.setASN)))
		t.setASN = append(t.setASN, set...)
	}
	t.setOff = append(t.setOff, uint32(len(t.setASN)))
	t.info.PrefixesV4, t.info.PrefixesV6 = len(v4), len(v6)
	t.info.Ranges = len(t.v4.starts) + len(t.v6.starts)
	t.info.OriginSets = t.numSets() - 1
	t.info.Skipped = b.skipped
	t.info.SkippedExamples = b.samples
	return t
}

// ErrFileEmpty reports a prefix-to-AS file with no prefix in it that
// parsed: a truncated download, or a page of something else.
var ErrFileEmpty = errors.New("no prefix-to-AS lines in the file")

// ParseTable builds a table from prefix-to-AS data, each reader one
// file, gzip-compressed or not. names label the readers in messages. A
// reader with no line that parses is an error.
func ParseTable(names []string, readers []io.Reader) (*Table, error) {
	if len(names) != len(readers) {
		return nil, fmt.Errorf("asn: %d names for %d readers", len(names), len(readers))
	}
	b := newASNBuilder()
	for i, r := range readers {
		n, err := b.read(names[i], r)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return nil, fmt.Errorf("%s: %w", names[i], ErrFileEmpty)
		}
	}
	return b.build(), nil
}

// LoadTable reads prefix-to-AS files, IPv4 and IPv6 alike, each
// gzip-compressed or not (as the file's first bytes say, whatever its name).
// A file that cannot be read, or that has no line that parses, is an error;
// lines that do not parse are skipped and counted in the table's Info.
func LoadTable(paths ...string) (*Table, error) {
	var l Loader
	return l.Load(paths)
}

// Loader loads prefix-to-AS files and reloads them only when they change.
// The zero value is ready to use, and it is safe for concurrent use.
type Loader struct {
	// Now, if set, is the clock LoadedAt is read from.
	Now func() time.Time

	mu    sync.Mutex
	table *Table
	paths []string
	stats []fileStat
	sum   [sha256.Size]byte
}

type fileStat struct {
	size  int64
	mtime time.Time
}

// Load returns the table read from paths. If the files are the ones the
// last successful Load read and have the same size and modification time,
// or have different ones but the same contents, it returns that table
// without parsing anything. If they cannot be loaded it returns the error
// and the last table loaded, which is nil if there is none.
func (l *Loader) Load(paths []string) (*Table, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(paths) == 0 {
		return l.table, errors.New("asn: no prefix-to-AS files named")
	}
	stats := make([]fileStat, len(paths))
	for i, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			return l.table, err
		}
		stats[i] = fileStat{fi.Size(), fi.ModTime()}
	}
	samePaths := slices.Equal(paths, l.paths)
	if l.table != nil && samePaths && sameStats(stats, l.stats) {
		return l.table, nil
	}
	start := time.Now()
	contents := make([][]byte, len(paths))
	sums := make([]string, len(paths))
	h := sha256.New()
	for i, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return l.table, err
		}
		contents[i] = data
		_, _ = fmt.Fprintf(h, "%d:%s\x00%d\x00", len(p), p, len(data))
		_, _ = h.Write(data)
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	if l.table != nil && samePaths && sum == l.sum {
		l.stats = stats
		return l.table, nil
	}
	readers := make([]io.Reader, len(contents))
	for i, c := range contents {
		readers[i] = bytes.NewReader(c)
		fileSum := sha256.Sum256(c)
		sums[i] = hex.EncodeToString(fileSum[:])
	}
	t, err := ParseTable(paths, readers)
	if err != nil {
		return l.table, err
	}
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	t.info.LoadedAt = now()
	t.info.LoadTime = time.Since(start)
	t.info.Files = make([]File, len(paths))
	for i, p := range paths {
		t.info.Files[i] = File{Path: p, Size: stats[i].size, ModTime: stats[i].mtime, SHA256: sums[i]}
	}
	l.table, l.paths, l.stats, l.sum = t, slices.Clone(paths), stats, sum
	return t, nil
}

func sameStats(a, b []fileStat) bool {
	return slices.EqualFunc(a, b, func(x, y fileStat) bool { return x.size == y.size && x.mtime.Equal(y.mtime) })
}

// Reset forgets the last table loaded, so the next Load reads its files
// afresh and has nothing to fall back on if it fails.
func (l *Loader) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.table, l.paths, l.stats, l.sum = nil, nil, nil, [sha256.Size]byte{}
}

// Table returns the last table loaded, or nil.
func (l *Loader) Table() *Table {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.table
}

// ParseASN reads an AS number written as "AS64500" or "64500". Zero is
// not an AS number.
func ParseASN(s string) (uint32, error) {
	t := s
	if len(t) > 2 && strings.EqualFold(t[:2], "AS") {
		t = t[2:]
	}
	n, err := strconv.ParseUint(t, 10, 32)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("%q is not an AS number (want e.g. AS64500 or 64500)", s)
	}
	return uint32(n), nil
}
