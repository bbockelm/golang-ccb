package ccbserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-ccb/asn"
)

// Automatic trust tiers.
//
// The broker learns which address blocks its pool uses. A block is an IPv4
// /24 or an IPv6 /48, whatever the class's source prefix. A block becomes
// known when a connection or carrier pipe from it is authorized as a real
// identity at a level that vouches (vouches, notePipeAuthorized): the same
// rule that vouches for a source. A known block stays known while it keeps
// authorizing; trustForgetAfter without one forgets it.
//
// A known block is demoted when its sources pile up lockouts while producing
// few successes: within trustDemoteWindow, at least trustDemoteSources
// distinct sources in it were locked out and it had more lockouts than
// successful authorizations. A demoted block is not learned again for
// trustCooldown, extended by each later lockout while that still holds, or
// until its successes in the window outnumber its lockouts there.
//
// Only blocks that have authorized are remembered, so a flood of new
// addresses adds nothing here. The table is bounded: when it is full the
// block whose last success is oldest makes room, and an IPv6 /32 holds at
// most maxTrustBlocksPer32 blocks, its own oldest making room, so one
// allocation cannot fill the table or pin it. Known blocks are saved to a small file so they
// survive a restart (see trustStore.save).
//
// Under pressure on a resource shared before authorization, the sources in
// blocks that are not known share a bounded slice of it (tiers.go).

const (
	trustBlockBitsV4 = 24
	trustBlockBitsV6 = 48

	// trustForgetAfter is how long a known block stays known without a
	// successful authorization.
	trustForgetAfter = 30 * 24 * time.Hour
	// trustDemoteWindow, trustDemoteSources: a known block is demoted when at
	// least trustDemoteSources distinct sources in it were locked out within
	// trustDemoteWindow and it had more lockouts than successes in that
	// window.
	trustDemoteWindow  = 24 * time.Hour
	trustDemoteSources = 3
	// trustCooldown is how long after its last lockout a demoted block is
	// not learned again.
	trustCooldown = 24 * time.Hour

	// maxTrustBlocks bounds the blocks remembered; maxTrustBlocksPer32 the
	// IPv6 /48s remembered in one /32. Past either, the block whose last
	// success is oldest (in the table, or in the /32) is dropped to make
	// room; drops are counted in the log.
	maxTrustBlocks      = 65536
	maxTrustBlocksPer32 = 256
	// maxLockoutNotes bounds the lockouts remembered per block, for
	// demotion; past it the oldest are dropped.
	maxLockoutNotes = 64

	// trustSaveEvery is how often the file is rewritten when only the times
	// of the last successes have changed. A block learned, demoted or
	// forgotten is saved at the next sweep.
	trustSaveEvery = time.Hour
	// maxTrustFileSize bounds the state file read at startup. A save never
	// writes more than trustSaveBudget, below it.
	maxTrustFileSize = 64 << 20
	// trustFileVersion is the state file's format.
	trustFileVersion = 1
)

// Journal record types for trust changes.
const (
	recordTrustKnown     = "app.ccb.trust.known"
	recordTrustDemoted   = "app.ccb.trust.demoted"
	recordTrustForgotten = "app.ccb.trust.forgotten"
)

// What made a block known, for its record.
const (
	trustCauseCommand      = "command"
	trustCauseRegistration = "registration"
	trustCausePipe         = "pipe"
)

// blockOf is the block a holds: its /24 or /48.
func blockOf(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := trustBlockBitsV6
	if a.Is4() {
		bits = trustBlockBitsV4
	}
	return netip.PrefixFrom(a, bits).Masked()
}

// blockState is what is kept about one block that has authorized.
type blockState struct {
	known       bool
	since       time.Time // when it became known
	lastSuccess time.Time
	// cooledUntil, for a demoted block, is when it may be learned again.
	cooledUntil time.Time
	lockouts    []lockoutNote // within trustDemoteWindow, oldest first
	// succ counts successes per hour, as a ring: succ[h%24] is hour h
	// (Unix hours), for hours down to succHour-23.
	succ     [24]uint32
	succHour int64
}

type lockoutNote struct {
	at     time.Time
	source string
}

func unixHour(t time.Time) int64 { return t.Unix() / 3600 }

// addSuccess counts one success at now.
func (st *blockState) addSuccess(now time.Time) {
	st.advance(unixHour(now))
	st.succ[st.succHour%24]++
}

// advance moves the ring to hour h, emptying the hours it passes.
func (st *blockState) advance(h int64) {
	if h <= st.succHour {
		return
	}
	if h-st.succHour >= 24 {
		st.succ = [24]uint32{}
	} else {
		for i := st.succHour + 1; i <= h; i++ {
			st.succ[i%24] = 0
		}
	}
	st.succHour = h
}

// savedSuccesses is the ring as the file keeps it: the hours of the last
// trustDemoteWindow with successes, oldest first.
func (st *blockState) savedSuccesses(now time.Time) []trustFileHour {
	st.advance(unixHour(now))
	var out []trustFileHour
	for h := st.succHour - 23; h <= st.succHour; h++ {
		if c := st.succ[((h%24)+24)%24]; c > 0 {
			out = append(out, trustFileHour{Hour: h, Count: c})
		}
	}
	return out
}

// loadSuccesses fills the ring from the file's hours: an hour in the future
// counts as now's, and one more than a day old not at all.
func (st *blockState) loadSuccesses(hours []trustFileHour, now time.Time) {
	st.succ, st.succHour = [24]uint32{}, unixHour(now)
	for _, e := range hours {
		h := min(e.Hour, st.succHour)
		if st.succHour-h >= 24 {
			continue
		}
		i := ((h % 24) + 24) % 24
		st.succ[i] = uint32(min(uint64(st.succ[i])+uint64(e.Count), math.MaxUint32))
	}
}

// successes counts the successes in the last trustDemoteWindow.
func (st *blockState) successes(now time.Time) int {
	st.advance(unixHour(now))
	n := 0
	for _, c := range st.succ {
		n += int(c)
	}
	return n
}

// pruneLockouts drops the lockouts older than trustDemoteWindow.
func (st *blockState) pruneLockouts(now time.Time) {
	i := 0
	for i < len(st.lockouts) && now.Sub(st.lockouts[i].at) > trustDemoteWindow {
		i++
	}
	if i > 0 {
		st.lockouts = append(st.lockouts[:0:0], st.lockouts[i:]...)
	}
}

// demotable reports whether the block's last trustDemoteWindow demotes it:
// at least trustDemoteSources distinct sources locked out, and more
// lockouts than successes. It returns the counts for the record.
func (st *blockState) demotable(now time.Time) (lockouts, sources, succ int, ok bool) {
	st.pruneLockouts(now)
	distinct := map[string]bool{}
	for _, n := range st.lockouts {
		distinct[n.source] = true
	}
	succ = st.successes(now)
	lockouts, sources = len(st.lockouts), len(distinct)
	return lockouts, sources, succ, sources >= trustDemoteSources && lockouts > succ
}

// trustStore is the broker's knowledge of which blocks its pool uses.
type trustStore struct {
	now func() time.Time
	log *slog.Logger

	// knownCount is how many blocks are known, read without the lock on
	// every admission.
	knownCount atomic.Int64

	mu     sync.RWMutex
	blocks map[netip.Prefix]*blockState
	// per32 holds the IPv6 blocks remembered in each /32.
	per32    map[netip.Prefix]map[netip.Prefix]struct{}
	table    *ASNTable
	knownASN map[string]int // known blocks per origin key
	journal  audit.AppRecorder
	// describe gives the class and origins of an address for a record; set
	// by the limiter, and called with no lock held.
	describe func(netip.Addr) (class string, asns []uint32)
	// orgs is the AS organizations table for log lines, set by the limiter
	// before use; nil, or returning nil, for none.
	orgs func() *ASNOrgTable

	path      string
	dirty     bool // learned, demoted or forgotten since the last save
	touched   bool // a success's time changed since the last save
	savedAt   time.Time
	evicted   int // blocks dropped for room, since the last sweep
	saveErrAt time.Time
}

func newTrustStore(log *slog.Logger) *trustStore {
	return &trustStore{now: time.Now, log: log, blocks: map[netip.Prefix]*blockState{},
		per32: map[netip.Prefix]map[netip.Prefix]struct{}{}, knownASN: map[string]int{}}
}

// anyKnown reports whether any block is known: until one is, every source is
// unknown and tiers change nothing.
func (t *trustStore) anyKnown() bool { return t != nil && t.knownCount.Load() > 0 }

// known reports whether a's block is known.
func (t *trustStore) known(a netip.Addr) bool {
	if t == nil || !a.IsValid() || t.knownCount.Load() == 0 {
		return false
	}
	b := blockOf(a)
	t.mu.RLock()
	defer t.mu.RUnlock()
	st := t.blocks[b]
	return st != nil && st.known
}

// asnKnown reports whether the origin key k has a known block.
func (t *trustStore) asnKnown(k string) bool {
	if t == nil || k == "" {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.knownASN[k] > 0
}

// setTable sets the prefix-to-AS table known blocks' origins are looked up
// in, and recounts the known ASNs by it.
func (t *trustStore) setTable(tab *ASNTable) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.table = tab
	t.knownASN = map[string]int{}
	for b, st := range t.blocks {
		if st.known {
			t.addASNLocked(b, 1)
		}
	}
}

func (t *trustStore) addASNLocked(b netip.Prefix, d int) {
	k := asnKey(t.table, b.Addr())
	if k == "" {
		return
	}
	if n := t.knownASN[k] + d; n > 0 {
		t.knownASN[k] = n
	} else {
		delete(t.knownASN, k)
	}
}

// asnKey is the key a's origins are budgeted under: its origin AS numbers,
// ascending, as asn.OriginText renders them ("AS64496" or, for a prefix with
// several origins, "AS64497,AS64498"); "" when tab does not list a.
func asnKey(tab *ASNTable, a netip.Addr) string {
	if tab == nil || !a.IsValid() {
		return ""
	}
	return asn.OriginText(tab.Origins(a))
}

// success notes that a connection or pipe from a was authorized as a real
// identity, and reports whether that made its block known.
func (t *trustStore) success(a netip.Addr) (learned bool) {
	if t == nil || !a.IsValid() {
		return false
	}
	b := blockOf(a)
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.blocks[b]
	if st == nil {
		st = &blockState{}
		t.addBlockLocked(b, st)
	}
	if st.lastSuccess.IsZero() || now.Sub(st.lastSuccess) >= time.Minute {
		t.touched = true
	}
	st.lastSuccess = now
	st.addSuccess(now)
	if st.known {
		return false
	}
	if now.Before(st.cooledUntil) {
		// Demoted: learned again early only once its successes in the
		// window outnumber its lockouts there.
		st.pruneLockouts(now)
		if st.successes(now) <= len(st.lockouts) {
			return false
		}
	}
	st.known, st.since, st.cooledUntil, st.lockouts = true, now, time.Time{}, nil
	t.knownCount.Add(1)
	t.addASNLocked(b, 1)
	t.dirty = true
	return true
}

// addBlockLocked remembers st for b, first dropping the block whose last
// success is oldest if the table, or b's IPv6 /32, is full. The caller
// holds t.mu.
func (t *trustStore) addBlockLocked(b netip.Prefix, st *blockState) {
	if p32, ok := v6slash32(b); ok && len(t.per32[p32]) >= maxTrustBlocksPer32 {
		t.evictOldestInLocked(t.per32[p32])
	}
	if len(t.blocks) >= maxTrustBlocks {
		t.evictOldSampleLocked()
	}
	t.blocks[b] = st
	if p32, ok := v6slash32(b); ok {
		if t.per32[p32] == nil {
			t.per32[p32] = map[netip.Prefix]struct{}{}
		}
		t.per32[p32][b] = struct{}{}
	}
	if st.known {
		t.knownCount.Add(1)
		t.addASNLocked(b, 1)
	}
}

// removeBlockLocked forgets b. The caller holds t.mu.
func (t *trustStore) removeBlockLocked(b netip.Prefix) {
	st := t.blocks[b]
	if st == nil {
		return
	}
	delete(t.blocks, b)
	if p32, ok := v6slash32(b); ok {
		delete(t.per32[p32], b)
		if len(t.per32[p32]) == 0 {
			delete(t.per32, p32)
		}
	}
	if st.known {
		t.knownCount.Add(-1)
		t.addASNLocked(b, -1)
	}
	t.dirty = true
}

// evictSampleSize is how many blocks a full table looks at to find one to
// drop. Go's map iteration starts at a random place, so this is a random
// sample, and its oldest is among the oldest overall without scanning the
// whole table under the lock every admission reads.
const evictSampleSize = 64

// evictOldSampleLocked drops the block whose last success is oldest of a
// random sample of the table. The caller holds t.mu.
func (t *trustStore) evictOldSampleLocked() {
	var victim netip.Prefix
	var oldest time.Time
	n := 0
	for b, st := range t.blocks {
		if n == 0 || st.lastSuccess.Before(oldest) {
			victim, oldest = b, st.lastSuccess
		}
		if n++; n == evictSampleSize {
			break
		}
	}
	if n > 0 {
		t.removeBlockLocked(victim)
		t.evicted++
	}
}

// evictOldestInLocked drops, of the blocks in set (at most
// maxTrustBlocksPer32), the one whose last success is oldest. The caller
// holds t.mu.
func (t *trustStore) evictOldestInLocked(set map[netip.Prefix]struct{}) {
	var victim netip.Prefix
	var oldest time.Time
	found := false
	for b := range set {
		if st := t.blocks[b]; st != nil && (!found || st.lastSuccess.Before(oldest)) {
			victim, oldest, found = b, st.lastSuccess, true
		}
	}
	if found {
		t.removeBlockLocked(victim)
		t.evicted++
	}
}

// v6slash32 is the IPv6 /32 an IPv6 block is in.
func v6slash32(b netip.Prefix) (netip.Prefix, bool) {
	if !b.Addr().Is6() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(b.Addr(), 32).Masked(), true
}

// knownEffect is the log line and record for a block a made known.
func (t *trustStore) knownEffect(a netip.Addr, cause string) func() {
	j, log, describe := t.recorder()
	b := blockOf(a)
	now := t.now()
	return func() {
		class, asns := describeAddr(describe, a)
		if log != nil {
			log.Info("address block is now known", withASN([]any{"block", b.String(), "class", class,
				"peer", a.String(), "cause", cause}, asns, t.orgTable())...)
		}
		if j == nil {
			return
		}
		e := audit.NewAppEvent(recordTrustKnown, "")
		e.Time = now
		e.Outcome = "known"
		e.Reason = cause
		e.Subject = b.String()
		e.Peer = a.String()
		e.Details = map[string]any{"Class": class}
		addASNDetail(e.Details, asns)
		j.RecordApp(context.Background(), e)
	}
}

func (t *trustStore) recorder() (audit.AppRecorder, *slog.Logger, func(netip.Addr) (string, []uint32)) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.journal, t.log, t.describe
}

// orgTable is the AS organizations table for log lines, or nil.
func (t *trustStore) orgTable() *ASNOrgTable {
	if t.orgs == nil {
		return nil
	}
	return t.orgs()
}

func describeAddr(f func(netip.Addr) (string, []uint32), a netip.Addr) (string, []uint32) {
	if f == nil {
		return "", nil
	}
	return f(a)
}

// lockout notes that source, holding a, was locked out. It returns the
// demotion's log line and record if the block's lockouts now demote it, and
// nil otherwise. A block that never authorized is not tracked.
func (t *trustStore) lockout(a netip.Addr, source string) func() {
	if t == nil || !a.IsValid() {
		return nil
	}
	b := blockOf(a)
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.blocks[b]
	if st == nil {
		return nil
	}
	st.pruneLockouts(now)
	if len(st.lockouts) >= maxLockoutNotes {
		st.lockouts = append(st.lockouts[:0:0], st.lockouts[1:]...)
	}
	st.lockouts = append(st.lockouts, lockoutNote{at: now, source: source})
	nLock, nSrc, succ, demote := st.demotable(now)
	if !st.known {
		// Demoted already: the cool-down runs on only while the block
		// still would be.
		if c := now.Add(trustCooldown); demote && c.After(st.cooledUntil) {
			st.cooledUntil = c
			t.dirty = true
		}
		return nil
	}
	if !demote {
		return nil
	}
	st.known = false
	st.cooledUntil = now.Add(trustCooldown)
	t.knownCount.Add(-1)
	t.addASNLocked(b, -1)
	t.dirty = true
	j, log, describe := t.journal, t.log, t.describe
	until := st.cooledUntil
	return func() {
		class, asns := describeAddr(describe, b.Addr())
		if log != nil {
			log.Warn("address block is no longer known: its sources keep being locked out",
				withASN([]any{"block", b.String(), "class", class, "lockouts", nLock, "sources", nSrc,
					"successes", succ, "relearn_after", until.UTC().Format(time.RFC3339)}, asns, t.orgTable())...)
		}
		if j == nil {
			return
		}
		e := audit.NewAppEvent(recordTrustDemoted, "")
		e.Time = now
		e.Outcome = "demoted"
		e.Reason = "lockouts"
		e.Subject = b.String()
		e.Peer = a.String()
		e.Details = map[string]any{
			"Class":     class,
			"Lockouts":  nLock,
			"Sources":   nSrc,
			"Successes": succ,
			"Until":     until.Unix(),
		}
		addASNDetail(e.Details, asns)
		j.RecordApp(context.Background(), e)
	}
}

// sweep forgets known blocks quiet for trustForgetAfter and demoted blocks
// whose cool-down has passed, and saves the file if it is due. It returns
// what the forgetting has to log and record.
func (t *trustStore) sweep() effects {
	if t == nil {
		return nil
	}
	now := t.now()
	t.mu.Lock()
	var fx effects
	type gone struct {
		b           netip.Prefix
		since, last time.Time
	}
	var forgotten []gone
	for b, st := range t.blocks {
		st.pruneLockouts(now)
		switch {
		case st.known && now.Sub(st.lastSuccess) > trustForgetAfter:
			forgotten = append(forgotten, gone{b, st.since, st.lastSuccess})
			t.removeBlockLocked(b)
		case !st.known && !now.Before(st.cooledUntil):
			t.removeBlockLocked(b)
		}
	}
	evicted := t.evicted
	t.evicted = 0
	j, log, describe := t.journal, t.log, t.describe
	t.mu.Unlock()

	sort.Slice(forgotten, func(i, k int) bool { return forgotten[i].b.String() < forgotten[k].b.String() })
	for _, g := range forgotten {
		fx = append(fx, func() {
			class, asns := describeAddr(describe, g.b.Addr())
			if log != nil {
				log.Info("address block forgotten: no authorization from it for 30 days",
					withASN([]any{"block", g.b.String(), "class", class,
						"last_success", g.last.UTC().Format(time.RFC3339)}, asns, t.orgTable())...)
			}
			if j == nil {
				return
			}
			e := audit.NewAppEvent(recordTrustForgotten, "")
			e.Time = now
			e.Outcome = "forgotten"
			e.Reason = "quiet"
			e.Subject = g.b.String()
			e.Details = map[string]any{
				"Class":       class,
				"KnownSince":  g.since.Unix(),
				"LastSuccess": g.last.Unix(),
			}
			addASNDetail(e.Details, asns)
			j.RecordApp(context.Background(), e)
		})
	}
	if evicted > 0 && log != nil {
		fx = append(fx, func() {
			log.Warn("address blocks dropped to make room: the table of known blocks, or an IPv6 /32's share of it, is full",
				"dropped", evicted, "limit", maxTrustBlocks, "per_ipv6_32", maxTrustBlocksPer32)
		})
	}
	t.saveIfDue(now, false)
	return fx
}

// counts is how many blocks are known, and in how many origin keys.
func (t *trustStore) counts() (blocks, asns int) {
	if t == nil {
		return 0, 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return int(t.knownCount.Load()), len(t.knownASN)
}

// knownASNs lists the origin keys with known blocks, those with the most
// blocks first.
func (t *trustStore) knownASNs() []string {
	t.mu.RLock()
	type kc struct {
		k string
		n int
	}
	all := make([]kc, 0, len(t.knownASN))
	for k, n := range t.knownASN {
		all = append(all, kc{k, n})
	}
	t.mu.RUnlock()
	sort.Slice(all, func(i, j int) bool { return all[i].n > all[j].n || (all[i].n == all[j].n && all[i].k < all[j].k) })
	out := make([]string, len(all))
	for i, e := range all {
		out[i] = e.k
	}
	return out
}

// The state file.
//
// It is JSON, unindented. Each block's lockouts of the last day are kept as
// two arrays, "la" (Unix times) and "lf" (sources), and its successes as
// "s": the Unix hour of the first count, then a count per hour up to the
// last hour with any. Files written before kept them as "lockouts" and
// "successes" lists of objects; those are still read. A broker that knows
// neither ignores both and keeps the rest.

// trustSaveBudget is the most a save writes: room under maxTrustFileSize
// for what load reads. A var for tests.
var trustSaveBudget = maxTrustFileSize - 4096

type trustFile struct {
	Version int              `json:"version"`
	Blocks  []trustFileBlock `json:"blocks"`
}

type trustFileBlock struct {
	Block       string `json:"block"`
	Known       bool   `json:"known"`
	KnownSince  int64  `json:"known_since,omitempty"`
	LastSuccess int64  `json:"last_success,omitempty"`
	CooledUntil int64  `json:"cooled_until,omitempty"`
	// LockoutAt and LockoutFrom are the block's lockouts in the last day,
	// for the rules that demote it and learn it again: when, and which
	// source.
	LockoutAt   []int64  `json:"la,omitempty"`
	LockoutFrom []string `json:"lf,omitempty"`
	// Successes are the block's authorizations of the last day, counted
	// per hour, so a restart does not leave its lockouts unanswered: the
	// Unix hour of the first count, then the counts.
	Successes []int64 `json:"s,omitempty"`

	// OldLockouts and OldSuccesses are the same as files written before
	// kept them; read, never written.
	OldLockouts  []trustFileLockout `json:"lockouts,omitempty"`
	OldSuccesses []trustFileHour    `json:"successes,omitempty"`
}

// encodeHours packs the hours of a ring as Successes keeps them.
func encodeHours(hours []trustFileHour) []int64 {
	if len(hours) == 0 {
		return nil
	}
	base := hours[0].Hour
	out := make([]int64, 1+hours[len(hours)-1].Hour-base+1)
	out[0] = base
	for _, h := range hours {
		out[1+h.Hour-base] = int64(h.Count)
	}
	return out
}

// decodeHours unpacks Successes; counts out of range are dropped.
func decodeHours(s []int64) []trustFileHour {
	if len(s) < 2 || len(s) > 1+24 {
		return nil
	}
	var out []trustFileHour
	for i, c := range s[1:] {
		if c > 0 && c <= math.MaxUint32 {
			out = append(out, trustFileHour{Hour: s[0] + int64(i), Count: uint32(c)})
		}
	}
	return out
}

type trustFileHour struct {
	Hour  int64  `json:"hour"` // Unix time / 3600
	Count uint32 `json:"count"`
}

type trustFileLockout struct {
	At     int64  `json:"at"`
	Source string `json:"source"`
}

// load reads the blocks saved at path, if it exists, and saves to it from
// then on. A block that has since gone quiet for trustForgetAfter is not
// restored. Times in the file's future -- saved while the clock was wrong,
// say -- are taken as now (a cool-down as trustCooldown from now). A file
// that does not parse is reported, and the broker starts with no known
// blocks and replaces it at the next save. Temporary files a save left
// behind are removed.
func (t *trustStore) load(path string) (int, error) {
	t.mu.Lock()
	t.path = path
	t.mu.Unlock()
	if path == "" {
		return 0, nil
	}
	removeLeftovers(path)
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTrustFileSize+1))
	if err != nil {
		return 0, err
	}
	if len(data) > maxTrustFileSize {
		return 0, fmt.Errorf("%s is larger than %d bytes", path, maxTrustFileSize)
	}
	var tf trustFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	if tf.Version != trustFileVersion {
		return 0, fmt.Errorf("%s: format version %d, want %d", path, tf.Version, trustFileVersion)
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, fb := range tf.Blocks {
		b, err := netip.ParsePrefix(fb.Block)
		if err != nil || b != b.Masked() || b != blockOf(b.Addr()) {
			continue
		}
		st := &blockState{known: fb.Known, lastSuccess: notAfter(time.Unix(fb.LastSuccess, 0), now)}
		if fb.KnownSince != 0 {
			st.since = notAfter(time.Unix(fb.KnownSince, 0), now)
		}
		if fb.CooledUntil != 0 {
			st.cooledUntil = notAfter(time.Unix(fb.CooledUntil, 0), now.Add(trustCooldown))
		}
		lockouts := fb.OldLockouts
		for i := range min(len(fb.LockoutAt), len(fb.LockoutFrom)) {
			lockouts = append(lockouts, trustFileLockout{At: fb.LockoutAt[i], Source: fb.LockoutFrom[i]})
		}
		for _, l := range lockouts {
			if len(st.lockouts) == maxLockoutNotes {
				break
			}
			st.lockouts = append(st.lockouts, lockoutNote{at: notAfter(time.Unix(l.At, 0), now), source: l.Source})
		}
		sort.Slice(st.lockouts, func(i, j int) bool { return st.lockouts[i].at.Before(st.lockouts[j].at) })
		st.pruneLockouts(now)
		st.loadSuccesses(append(fb.OldSuccesses, decodeHours(fb.Successes)...), now)
		if st.known && now.Sub(st.lastSuccess) > trustForgetAfter {
			continue
		}
		if !st.known && !now.Before(st.cooledUntil) {
			continue
		}
		if t.blocks[b] != nil {
			continue
		}
		t.addBlockLocked(b, st)
	}
	t.evicted = 0
	t.savedAt = now
	return int(t.knownCount.Load()), nil
}

// notAfter is t, or limit if t is later.
func notAfter(t, limit time.Time) time.Time {
	if t.After(limit) {
		return limit
	}
	return t
}

// saveIfDue writes the file when a block was learned, demoted or forgotten
// since the last save, when only success times changed and trustSaveEvery
// has passed, or, with final, when anything changed.
func (t *trustStore) saveIfDue(now time.Time, final bool) {
	t.mu.Lock()
	due := t.path != "" && (t.dirty || (t.touched && (final || now.Sub(t.savedAt) >= trustSaveEvery)))
	if !due {
		t.mu.Unlock()
		return
	}
	blocks := make([]trustFileBlock, 0, len(t.blocks))
	for b, st := range t.blocks {
		fb := trustFileBlock{Block: b.String(), Known: st.known, LastSuccess: st.lastSuccess.Unix()}
		if !st.since.IsZero() {
			fb.KnownSince = st.since.Unix()
		}
		if !st.cooledUntil.IsZero() {
			fb.CooledUntil = st.cooledUntil.Unix()
		}
		st.pruneLockouts(now)
		for _, n := range st.lockouts {
			fb.LockoutAt = append(fb.LockoutAt, n.at.Unix())
			fb.LockoutFrom = append(fb.LockoutFrom, n.source)
		}
		fb.Successes = encodeHours(st.savedSuccesses(now))
		blocks = append(blocks, fb)
	}
	path, log := t.path, t.log
	t.dirty, t.touched, t.savedAt = false, false, now
	t.mu.Unlock()
	data, trimmed, dropped, err := encodeTrustFile(blocks, trustSaveBudget)
	if err == nil {
		err = writeFileAtomic(path, data)
	}
	if err == nil && (trimmed > 0 || dropped > 0) && log != nil {
		log.Warn("the known address blocks did not all fit the trust file; the least recently active were saved without their last day's lockouts and successes, or left out",
			"file", path, "trimmed", trimmed, "left_out", dropped, "limit", trustSaveBudget)
	}
	if err != nil {
		t.mu.Lock()
		// Try again at the next sweep; log at most hourly.
		t.dirty = true
		quiet := now.Sub(t.saveErrAt) < time.Hour
		if !quiet {
			t.saveErrAt = now
		}
		t.mu.Unlock()
		if !quiet && log != nil {
			log.Error("could not save the known address blocks", "file", path, "error", err)
		}
	}
}

// encodeTrustFile encodes blocks as the trust file, in at most budget
// bytes. If they do not all fit, the blocks whose last success is oldest
// are saved without their lockouts and successes (trimmed) and, if that is
// not enough, left out (dropped), so the file is always one load reads.
func encodeTrustFile(blocks []trustFileBlock, budget int) (data []byte, trimmed, dropped int, err error) {
	// Most recently active first: the last to lose anything.
	sort.Slice(blocks, func(i, j int) bool {
		if blocks[i].LastSuccess != blocks[j].LastSuccess {
			return blocks[i].LastSuccess > blocks[j].LastSuccess
		}
		return blocks[i].Block < blocks[j].Block
	})
	head := fmt.Sprintf(`{"version":%d,"blocks":[`, trustFileVersion)
	const tail = "]}\n"
	enc := make([][]byte, len(blocks))
	total := len(head) + len(tail)
	for i := range blocks {
		if enc[i], err = json.Marshal(blocks[i]); err != nil {
			return nil, 0, 0, err
		}
		total += len(enc[i]) + 1
	}
	for i := len(blocks) - 1; i >= 0 && total > budget; i-- {
		bare := blocks[i]
		bare.LockoutAt, bare.LockoutFrom, bare.Successes = nil, nil, nil
		b, err := json.Marshal(bare)
		if err != nil {
			return nil, 0, 0, err
		}
		if len(b) < len(enc[i]) {
			total -= len(enc[i]) - len(b)
			enc[i] = b
			trimmed++
		}
	}
	n := len(enc)
	for n > 0 && total > budget {
		n--
		total -= len(enc[n]) + 1
		dropped++
	}
	enc = enc[:n]
	sort.Slice(enc, func(i, j int) bool { return string(enc[i]) < string(enc[j]) })
	out := make([]byte, 0, total)
	out = append(out, head...)
	for i, b := range enc {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, b...)
	}
	return append(out, tail...), trimmed, dropped, nil
}

// writeFileAtomic writes data to path by way of a temporary file in the
// same directory, renamed into place, so a reader never sees a partial file.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+tempInfix+"*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// tempInfix and the digits os.CreateTemp puts after it name the temporary
// file a save writes beside path, and nothing else.
const tempInfix = ".tmp-"

// removeLeftovers removes the temporary files an interrupted save to path
// left: exactly the names writeFileAtomic creates, and no other file.
func removeLeftovers(path string) {
	dir, base := filepath.Dir(path), filepath.Base(path)+tempInfix
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		rest, ok := strings.CutPrefix(e.Name(), base)
		if !ok || rest == "" || !e.Type().IsRegular() || strings.Trim(rest, "0123456789") != "" {
			continue
		}
		_ = os.Remove(filepath.Join(dir, e.Name()))
	}
}

// TrustFileName is the default name of the file htc-ccb keeps its known
// address blocks in, under $(SPOOL).
const TrustFileName = "htc-ccb-trust.json"

// SpoolFileCovered reports whether a VALID_SPOOL_FILES list names file, a
// file in the spool directory, so condor_preen leaves it alone. Entries are
// names or shell patterns, separated by commas or white space.
func SpoolFileCovered(validSpoolFiles, file string) bool {
	for _, e := range splitList(validSpoolFiles) {
		if ok, err := filepath.Match(e, file); err == nil && ok {
			return true
		}
		if strings.EqualFold(e, file) {
			return true
		}
	}
	return false
}
