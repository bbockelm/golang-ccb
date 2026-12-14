// Package asntest helps test programs that use package asn: a fake of
// CAIDA's dataset directories to download from, and generated
// prefix-to-AS and AS organizations data. It does not touch the network.
package asntest

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The names CAIDA's dataset directories use. They are package asn's own
// (CreationLog, LatestOrgFile), repeated here because asn's tests import
// this package; a test in asn checks that they agree.
const (
	// CreationLog lists a prefix-to-AS directory's files.
	CreationLog = "pfx2as-creation.log"
	// LatestOrg is the newest file of the AS organizations directory.
	LatestOrg = "latest.as-org2info.txt.gz"
)

// CAIDA serves dataset directories as CAIDA lays them out: prefix-to-AS
// directories (Publish) with a pfx2as-creation.log and dated files, and an
// AS organizations directory, /org, with a latest.as-org2info.txt.gz
// (SetOrg). Files are served with http.ServeContent, which answers
// If-None-Match and If-Modified-Since as Apache does, with an ETag from the
// file's contents. It is safe for concurrent use.
type CAIDA struct {
	mu    sync.Mutex
	files map[string]file
	logs  map[string][]logEntry
	reqs  []Request
	// override, if set, answers a request instead, when it returns true.
	override              func(w http.ResponseWriter, r *http.Request) bool
	inFlight, maxInFlight atomic.Int32
}

type file struct {
	data []byte
	mod  time.Time
}

type logEntry struct {
	seq, time int64
	path      string
}

// Request is a request CAIDA answered.
type Request struct {
	Path, IfNoneMatch, IfModifiedSince, UserAgent string
	Status                                        int
}

// NewCAIDA returns a CAIDA serving nothing yet.
func NewCAIDA() *CAIDA {
	return &CAIDA{files: map[string]file{}, logs: map[string][]logEntry{}}
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}

// ServeHTTP answers a request.
func (f *CAIDA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if n := f.inFlight.Add(1); n > f.maxInFlight.Load() {
		f.maxInFlight.Store(n)
	}
	defer f.inFlight.Add(-1)
	sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
	f.mu.Lock()
	override := f.override
	fl, ok := f.files[r.URL.Path]
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.reqs = append(f.reqs, Request{r.URL.Path, r.Header.Get("If-None-Match"), r.Header.Get("If-Modified-Since"),
			r.Header.Get("User-Agent"), sw.code})
		f.mu.Unlock()
	}()
	if override != nil && override(sw, r) {
		return
	}
	if !ok {
		http.NotFound(sw, r)
		return
	}
	sum := sha256.Sum256(fl.data)
	sw.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
	http.ServeContent(sw, r, r.URL.Path, fl.mod, bytes.NewReader(fl.data))
}

// Requests returns the requests answered since the last call.
func (f *CAIDA) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.reqs
	f.reqs = nil
	return r
}

// MaxInFlight is the most requests that were being answered at once.
func (f *CAIDA) MaxInFlight() int32 { return f.maxInFlight.Load() }

// SetOverride has o answer each request first; when it returns true, the
// request is answered. nil removes it.
func (f *CAIDA) SetOverride(o func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	f.override = o
	f.mu.Unlock()
}

// Publish adds a file to the prefix-to-AS directory dir (as "v4" or
// "v6", served at /v4/...), under a year/month directory as CAIDA does, and
// lists it in the directory's creation log with sequence number seq and
// time mod. It returns the file's path relative to the directory.
func (f *CAIDA) Publish(dir string, seq int64, name string, data []byte, mod time.Time) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	rel := mod.UTC().Format("2006/01/") + name
	f.files["/"+dir+"/"+rel] = file{data, mod}
	f.logs[dir] = append(f.logs[dir], logEntry{seq, mod.Unix(), rel})
	var b strings.Builder
	b.WriteString("# Format: 1\n# Fields: seqnum timestamp path\n# ----\n")
	for _, e := range f.logs[dir] {
		fmt.Fprintf(&b, "%d\t%d\t%s\n", e.seq, e.time, e.path)
	}
	f.files["/"+dir+"/"+CreationLog] = file{[]byte(b.String()), mod}
	return rel
}

// SetOrg serves data as /org/latest.as-org2info.txt.gz, last modified at
// mod.
func (f *CAIDA) SetOrg(data []byte, mod time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files["/org/"+LatestOrg] = file{data, mod}
}

// HandlerTransport answers requests with a handler, in memory, so that a
// testing/synctest bubble's clock can advance while it does.
type HandlerTransport struct{ http.Handler }

// RoundTrip answers req.
func (t HandlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	rec := httptest.NewRecorder()
	t.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// PrefixData makes a prefix-to-AS file of n prefixes of family "v4" (/24s
// in 10.0.0.0/8) or "v6" (/48s in 2001:db8::/32), each originated by asn.
func PrefixData(family string, n int, asn uint32) string {
	var b strings.Builder
	for i := range n {
		if family == "v4" {
			fmt.Fprintf(&b, "10.%d.%d.0\t24\t%d\n", i/256, i%256, asn)
		} else {
			fmt.Fprintf(&b, "2001:db8:%x::\t48\t%d\n", i, asn)
		}
	}
	return b.String()
}

// OrgData makes an AS organizations file naming n AS numbers from first,
// AS first+i held by organization "Org <i>" of country US.
func OrgData(first uint32, n int) string {
	var b strings.Builder
	b.WriteString("# format: aut|changed|aut_name|org_id|opaque_id|source\n")
	for i := range n {
		fmt.Fprintf(&b, "%d|20260101|AS-%d|ORG-%d|x|ARIN\n", first+uint32(i), i, i)
	}
	b.WriteString("# format: org_id|changed|org_name|country|source\n")
	for i := range n {
		fmt.Fprintf(&b, "ORG-%d|20260101|Org %d|US|ARIN\n", i, i)
	}
	return b.String()
}

// Gzip compresses s.
func Gzip(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := gzipBytes(s)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func gzipBytes(s string) ([]byte, error) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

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
	fullOnce       sync.Once
	fullV4, fullV6 []byte
	fullErr        error
	fullGlobalV6   = netip.MustParsePrefix("2000::/3")
	fullUnicastV4  = netip.MustParsePrefix("0.0.0.0/0")
)

// FullSizeTables returns gzip-compressed IPv4 and IPv6 prefix-to-AS files
// the size of the full routing tables, made once per process from a fixed
// seed, for benchmarks. The caller must not modify them.
func FullSizeTables(tb testing.TB) (v4, v6 []byte) {
	fullOnce.Do(func() {
		rng := rand.New(rand.NewPCG(1, 2))
		var v4, v6 strings.Builder
		var parents []netip.Prefix
		// The real files list each prefix once.
		seen := map[netip.Prefix]bool{}
		for len(seen) < benchV4Prefixes {
			var p netip.Prefix
			if len(parents) > 0 && rng.IntN(2) == 0 {
				parent := parents[rng.IntN(len(parents))]
				p = RandomIn(rng, parent, parent.Bits()+1+rng.IntN(24-parent.Bits()))
			} else {
				p = RandomIn(rng, fullUnicastV4, benchLen(rng, 8, benchV4Weights))
				for p.Addr().As4()[0] == 0 || p.Addr().As4()[0] >= 224 {
					p = RandomIn(rng, fullUnicastV4, p.Bits())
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
		for len(seen) < benchV6Prefixes {
			var p netip.Prefix
			if len(parents) > 0 && rng.IntN(2) == 0 {
				parent := parents[rng.IntN(len(parents))]
				p = RandomIn(rng, parent, parent.Bits()+1+rng.IntN(64-parent.Bits()))
			} else {
				p = RandomIn(rng, fullGlobalV6, benchV6Len(rng))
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
		if fullV4, fullErr = gzipBytes(v4.String()); fullErr == nil {
			fullV6, fullErr = gzipBytes(v6.String())
		}
	})
	if fullErr != nil {
		tb.Fatal(fullErr)
	}
	return fullV4, fullV6
}

// Probes returns n addresses for lookups in FullSizeTables, from a fixed
// seed: of every four, about three IPv4 addresses for which announced
// reports true (or any IPv4 address) and one random global IPv6 address.
func Probes(n int, announced func(netip.Addr) bool) []netip.Addr {
	rng := rand.New(rand.NewPCG(3, 4))
	var out []netip.Addr
	for len(out) < n-n/5 {
		var b [4]byte
		for i := range b {
			b[i] = byte(rng.IntN(256))
		}
		a := netip.AddrFrom4(b)
		if announced(a) || rng.IntN(4) == 0 {
			out = append(out, a)
		}
	}
	for len(out) < n {
		out = append(out, RandomIn(rng, fullGlobalV6, 128).Addr())
	}
	rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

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

// RandomIn returns a random prefix of length bits inside parent.
func RandomIn(rng *rand.Rand, parent netip.Prefix, bits int) netip.Prefix {
	b := parent.Addr().AsSlice()
	for i := parent.Bits(); i < bits; i++ {
		if rng.IntN(2) == 1 {
			b[i/8] |= 0x80 >> (i % 8)
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(a, bits).Masked()
}
