package ccbserver

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/htcondor/cedar/audit"
)

// fakeClock is a settable clock for the trust store and the HTTPS
// allowances.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// trustLimiter is a limiter whose trust store runs on clk and records to j.
func trustLimiter(t *testing.T, l Limits, clk *fakeClock) (*limiter, *fakeJournal, *logCatcher) {
	t.Helper()
	lm, j, lc := newRepLimiter(t, l)
	lm.setJournal(j)
	if clk != nil {
		lm.blocks.now = clk.now
	}
	return lm, j, lc
}

// daemonCommand is a command authorized at DAEMON for a real identity from
// ip.
func daemonCommand(ip string) audit.Event {
	return audit.Event{Type: audit.AuthzAllowed, Outcome: audit.Success, Authenticated: true,
		AuthMethod: "IDTOKENS", User: "condor@pool.example", Levels: []string{"DAEMON"}, Peer: ip + ":1"}
}

func known(lm *limiter, ip string) bool { return lm.blocks.known(netip.MustParseAddr(ip)) }

func TestBlockOf(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.77":              "192.0.2.0/24",
		"::ffff:192.0.2.77":       "192.0.2.0/24",
		"2001:db8:1234:5678::1":   "2001:db8:1234::/48",
		"2001:db8:1234:ffff:ff::": "2001:db8:1234::/48",
	} {
		if got := blockOf(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("blockOf(%s) = %s, want %s", in, got, want)
		}
	}
}

// A block becomes known when a connection from it is authorized as a real
// identity at a level that vouches, and only then: not by an anonymous
// READ, not by CLAIMTOBE, not by a pipe authorized by a CLAIMTOBE command.
// A verified carrier token, or a command from a real identity over a pipe,
// makes the pipe's block known. Each block made known is recorded once.
func TestBlockBecomesKnown(t *testing.T) {
	l := asnLimits(t, asnTestData)
	lm, j, _ := trustLimiter(t, l, nil)
	feed(lm, audit.Event{Type: audit.AuthzAllowed, Outcome: audit.Success, User: "unauthenticated@unmapped",
		Levels: []string{"READ"}, Peer: "203.0.113.5:1"}, 1)
	feed(lm, audit.Event{Type: audit.AuthzAllowed, Outcome: audit.Success, Authenticated: true,
		AuthMethod: "CLAIMTOBE", User: "condor@pool.example", Levels: []string{"DAEMON"}, Peer: "203.0.113.6:1"}, 1)
	if known(lm, "203.0.113.5") || lm.blocks.anyKnown() {
		t.Fatal("an anonymous READ or a CLAIMTOBE command made a block known")
	}

	// WRITE alone vouches, but does not make a block known.
	feed(lm, audit.Event{Type: audit.AuthzAllowed, Outcome: audit.Success, Authenticated: true,
		AuthMethod: "IDTOKENS", User: "condor@pool.example", Levels: []string{"WRITE"}, Peer: "198.51.100.7:1"}, 1)
	if lm.blocks.anyKnown() {
		t.Fatal("a WRITE command made a block known")
	}
	if !repVouched(lm, "198.51.100.7") {
		t.Fatal("setup: a WRITE command from a real identity did not vouch")
	}
	feed(lm, audit.Event{Type: audit.AuthzAllowed, Outcome: audit.Success, Authenticated: true,
		AuthMethod: "IDTOKENS", User: "condor@pool.example", Levels: []string{"ADVERTISE_STARTD"}, Peer: "203.0.113.30:1"}, 1)
	if !known(lm, "203.0.113.31") {
		t.Fatal("an ADVERTISE_STARTD command from a real identity did not make its block known")
	}
	feed(lm, daemonCommand("198.51.100.7"), 3)
	if !known(lm, "198.51.100.200") {
		t.Fatal("a DAEMON command from a real identity did not make its /24 known")
	}
	if known(lm, "198.51.101.1") {
		t.Fatal("a neighbouring /24 became known")
	}
	recs := j.of(recordTrustKnown)
	if len(recs) != 2 {
		t.Fatalf("%d known records for two blocks, want 2", len(recs))
	}
	r := recs[1]
	if r.Subject != "198.51.100.0/24" || r.Peer != "198.51.100.7" || r.Reason != trustCauseCommand ||
		r.Details["Class"] != defaultClassName || !slices.Equal(r.Details["ASNs"].([]any), []any{int64(64500)}) {
		t.Fatalf("known record %+v", r)
	}

	a := newPipeAdmitter(lm, 0, true)
	claim := mustAdmit(t, a, "192.0.2.9:1")
	claim.commandAuthorizes(false)
	claim.Authorized()
	if known(lm, "192.0.2.9") {
		t.Fatal("a pipe authorized by a CLAIMTOBE command made its block known")
	}
	real := mustAdmit(t, a, "192.0.2.10:1")
	real.commandAuthorizes(true)
	real.Authorized()
	if !known(lm, "192.0.2.9") {
		t.Fatal("a pipe authorized by a real identity did not make its block known")
	}
	if recs := j.of(recordTrustKnown); len(recs) != 3 || recs[2].Reason != trustCausePipe {
		t.Fatalf("records %+v", recs)
	}
	tok := mustAdmit(t, a, "[2001:db8:5::1]:1")
	tok.Authorized() // a verified token
	if !known(lm, "2001:db8:5:ffff::1") {
		t.Fatal("a pipe with a verified token did not make its /48 known")
	}
}

// Known blocks survive a restart through the file, written atomically; a
// block quiet for 30 days is not restored; a damaged file starts empty.
func TestTrustPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, TrustFileName)
	clk := newFakeClock()
	lm, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if _, err := lm.blocks.load(path); err != nil {
		t.Fatal(err)
	}
	lm.noteTrusted(ep("198.51.100.7"), trustCauseRegistration)
	clk.advance(31 * 24 * time.Hour)
	lm.noteTrusted(ep("203.0.113.9"), trustCauseRegistration)
	lm.blocks.sweep().run()
	lm.noteTrusted(ep("198.51.100.7"), trustCauseRegistration) // learned again
	lm.blocks.saveIfDue(clk.now(), true)

	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != TrustFileName {
		t.Fatalf("directory holds %v, want only the trust file", entries)
	}
	var tf trustFile
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &tf); err != nil || tf.Version != trustFileVersion || len(tf.Blocks) != 2 {
		t.Fatalf("file %s: %v", data, err)
	}

	lm2, _, _ := trustLimiter(t, DefaultLimits(), clk)
	n, err := lm2.blocks.load(path)
	if err != nil || n != 2 || !known(lm2, "198.51.100.1") || !known(lm2, "203.0.113.1") {
		t.Fatalf("restored %d blocks, err %v", n, err)
	}

	// A month later, with nothing heard: not restored.
	clk.advance(31 * 24 * time.Hour)
	lm3, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if n, err := lm3.blocks.load(path); err != nil || n != 0 || lm3.blocks.anyKnown() {
		t.Fatalf("restored %d stale blocks, err %v", n, err)
	}

	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	lm4, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if n, err := lm4.blocks.load(path); err == nil || n != 0 {
		t.Fatalf("a damaged file loaded %d blocks, err %v", n, err)
	}
	// It is replaced at the next save.
	lm4.noteTrusted(ep("192.0.2.1"), trustCauseCommand)
	lm4.blocks.sweep().run()
	data, _ = os.ReadFile(path)
	if !strings.Contains(string(data), "192.0.2.0/24") {
		t.Fatalf("the damaged file was not replaced: %s", data)
	}
}

// Success times alone are saved at most hourly; learning a block is saved
// at the next sweep.
func TestTrustSaveCadence(t *testing.T) {
	path := filepath.Join(t.TempDir(), TrustFileName)
	clk := newFakeClock()
	lm, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if _, err := lm.blocks.load(path); err != nil {
		t.Fatal(err)
	}
	lm.noteTrusted(ep("198.51.100.7"), trustCauseCommand)
	lm.blocks.sweep().run()
	st1, err := os.Stat(path)
	if err != nil {
		t.Fatal("learning a block was not saved at the sweep")
	}
	saved := func() int64 {
		var tf trustFile
		data, _ := os.ReadFile(path)
		_ = json.Unmarshal(data, &tf)
		return tf.Blocks[0].LastSuccess
	}
	first := saved()
	clk.advance(10 * time.Minute)
	lm.noteTrusted(ep("198.51.100.7"), trustCauseCommand)
	lm.blocks.sweep().run()
	if saved() != first {
		t.Fatal("a success time alone was saved within the hour")
	}
	clk.advance(time.Hour)
	lm.blocks.sweep().run()
	if saved() == first {
		t.Fatal("a success time was not saved after an hour")
	}
	_ = st1
}

// A known block quiet for 30 days is forgotten and recorded.
func TestTrustForgetsQuietBlocks(t *testing.T) {
	clk := newFakeClock()
	lm, j, _ := trustLimiter(t, asnLimits(t, asnTestData), clk)
	lm.noteTrusted(ep("198.51.100.7"), trustCauseCommand)
	clk.advance(29 * 24 * time.Hour)
	lm.blocks.sweep().run()
	if !known(lm, "198.51.100.7") {
		t.Fatal("forgotten after 29 days")
	}
	lm.noteTrusted(ep("198.51.100.8"), trustCauseCommand) // a success renews it
	clk.advance(29 * 24 * time.Hour)
	lm.blocks.sweep().run()
	if !known(lm, "198.51.100.7") {
		t.Fatal("a success did not renew the block")
	}
	clk.advance(2 * 24 * time.Hour)
	lm.blocks.sweep().run()
	if known(lm, "198.51.100.7") || lm.blocks.anyKnown() {
		t.Fatal("not forgotten after 31 quiet days")
	}
	recs := j.of(recordTrustForgotten)
	if len(recs) != 1 || recs[0].Subject != "198.51.100.0/24" || recs[0].Details["Class"] != defaultClassName ||
		recs[0].Details["ASNs"] == nil {
		t.Fatalf("forgotten records %+v", recs)
	}
	if b, a := lm.blocks.counts(); b != 0 || a != 0 {
		t.Fatalf("counts %d blocks %d asns after forgetting", b, a)
	}
}

// lockOutFor locks ip out on the probe track.
func lockOutFor(t *testing.T, lm *limiter, ip string) {
	t.Helper()
	before := len(lm.rep.bans)
	for range 20 {
		lm.rep.score(ep(ip), silentPipePenalty)
	}
	if lm.rep.lockoutCount() <= before {
		t.Fatalf("%s was not locked out", ip)
	}
}

// A known block is demoted when at least three distinct sources in it are
// locked out within a day and it had more lockouts than successes then. It
// is not learned again until a day after its last lockout.
func TestTrustDemotion(t *testing.T) {
	t.Run("lockouts outnumber successes", func(t *testing.T) {
		clk := newFakeClock()
		lm, j, _ := trustLimiter(t, asnLimits(t, asnTestData), clk)
		lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
		lockOutFor(t, lm, "198.51.100.7")
		lockOutFor(t, lm, "198.51.100.8")
		if !known(lm, "198.51.100.1") {
			t.Fatal("demoted after two sources")
		}
		lockOutFor(t, lm, "198.51.100.9")
		if known(lm, "198.51.100.1") {
			t.Fatal("not demoted after three sources' lockouts and one success")
		}
		recs := j.of(recordTrustDemoted)
		if len(recs) != 1 || recs[0].Subject != "198.51.100.0/24" || detailInt(t, recs[0], "Sources") != 3 ||
			detailInt(t, recs[0], "Lockouts") != 3 || detailInt(t, recs[0], "Successes") != 1 {
			t.Fatalf("demoted records %+v", recs)
		}
		// The lockout that demoted it names the tier it was in.
		starts := j.of(recordLockoutStart)
		if starts[len(starts)-1].Details["Tier"] != "known" {
			t.Fatalf("lockout record %+v", starts[len(starts)-1])
		}
		lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
		if known(lm, "198.51.100.1") {
			t.Fatal("learned again within the cool-down")
		}
		clk.advance(trustCooldown + time.Minute)
		lm.blocks.sweep().run()
		lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
		if !known(lm, "198.51.100.1") {
			t.Fatal("not learned again after the cool-down")
		}
	})
	t.Run("successes outnumber lockouts", func(t *testing.T) {
		clk := newFakeClock()
		lm, j, _ := trustLimiter(t, DefaultLimits(), clk)
		for range 3 {
			lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
		}
		for _, ip := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"} {
			lockOutFor(t, lm, ip)
		}
		if !known(lm, "198.51.100.1") || len(j.of(recordTrustDemoted)) != 0 {
			t.Fatal("demoted with as many successes as lockouts")
		}
		lockOutFor(t, lm, "198.51.100.10")
		if known(lm, "198.51.100.1") {
			t.Fatal("not demoted once lockouts outnumbered successes")
		}
	})
	t.Run("old successes do not count", func(t *testing.T) {
		clk := newFakeClock()
		lm, _, _ := trustLimiter(t, DefaultLimits(), clk)
		for range 10 {
			lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
		}
		clk.advance(25 * time.Hour)
		for _, ip := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"} {
			lockOutFor(t, lm, ip)
		}
		if known(lm, "198.51.100.1") {
			t.Fatal("successes from over a day ago kept the block known")
		}
	})
	t.Run("one source alone does not demote", func(t *testing.T) {
		lm, _, _ := trustLimiter(t, DefaultLimits(), newFakeClock())
		lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
		for range 5 {
			lockOutFor(t, lm, "198.51.100.7")
			lm.rep.mu.Lock()
			lm.rep.bans = map[banKey]*ban{}
			lm.rep.mu.Unlock()
		}
		if !known(lm, "198.51.100.1") {
			t.Fatal("one source's lockouts demoted its block")
		}
	})
}

// The log names the known ASNs at startup, and at most every ten minutes on
// reconfig.
func TestKnownASNsLogged(t *testing.T) {
	path := filepath.Join(t.TempDir(), TrustFileName)
	lm, _, _ := trustLimiter(t, asnLimits(t, asnTestData), nil)
	_, _ = lm.blocks.load(path)
	lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
	lm.noteTrusted(ep("203.0.113.1"), trustCauseCommand)
	lm.blocks.saveIfDue(time.Now(), true)

	lc := &logCatcher{}
	l := asnLimits(t, asnTestData)
	srv, err := New(Config{PublicAddress: "127.0.0.1:1", Security: plaintextSec(), Limits: l, TrustFile: path,
		Logger: slog.New(lc)})
	if err != nil {
		t.Fatal(err)
	}
	lines := lc.linesWith("known address blocks: the pool is these 2 ASNs")
	if len(lines) != 1 || !strings.Contains(lines[0], "AS64500 AS64500,AS64502") {
		t.Fatalf("startup lines %q", lines)
	}
	if err := srv.SetLimits(l); err != nil {
		t.Fatal(err)
	}
	if n := len(lc.linesWith("known address blocks: the pool is these")); n != 1 {
		t.Fatalf("%d lines after a prompt reconfig, want the startup one only", n)
	}
}

// A trust file whose times lie in the future -- saved while the clock was
// wrong, or copied from another host -- is loaded with them clamped: a last
// success at most now, a cool-down at most trustCooldown from now.
func TestTrustFileFromTheFuture(t *testing.T) {
	clk := newFakeClock()
	path := filepath.Join(t.TempDir(), TrustFileName)
	future := clk.now().Add(5 * 365 * 24 * time.Hour).Unix()
	tf := trustFile{Version: trustFileVersion, Blocks: []trustFileBlock{
		{Block: "198.51.100.0/24", Known: true, KnownSince: future, LastSuccess: future},
		{Block: "203.0.113.0/24", Known: false, LastSuccess: future, CooledUntil: future},
	}}
	data, _ := json.Marshal(tf)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	lm, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if _, err := lm.blocks.load(path); err != nil {
		t.Fatal(err)
	}
	lm.blocks.mu.RLock()
	st := lm.blocks.blocks[netip.MustParsePrefix("203.0.113.0/24")]
	lm.blocks.mu.RUnlock()
	if st == nil || st.cooledUntil.After(clk.now().Add(trustCooldown)) {
		t.Fatalf("a cool-down from the future was loaded as %+v", st)
	}
	clk.advance(31 * 24 * time.Hour)
	lm.blocks.sweep().run()
	if known(lm, "198.51.100.1") {
		t.Error("a block with no authorization for 31 days stays known: its saved last success is in the future")
	}
	clk.advance(2 * trustCooldown)
	lm.blocks.sweep().run()
	lm.noteTrusted(ep("203.0.113.7"), trustCauseRegistration)
	if !known(lm, "203.0.113.7") {
		t.Error("a demoted block is still not learned two cool-downs later: its saved cool-down ends in the future")
	}
}

// Temporary files a save left behind are removed when the file is loaded.
func TestTrustLoadRemovesLeftovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, TrustFileName)
	for _, n := range []string{path + ".tmp-123", path + ".tmp-456"} {
		if err := os.WriteFile(n, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Not the writer's names: kept.
	for _, n := range []string{"job_queue.log", TrustFileName + ".tmp123", TrustFileName + ".tmp-12a", "other.json.tmp-1"} {
		_ = os.WriteFile(filepath.Join(dir, n), nil, 0o600)
	}
	lm, _, _ := trustLimiter(t, DefaultLimits(), nil)
	if _, err := lm.blocks.load(path); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 4 {
		t.Fatalf("directory holds %v, want the four other files only", entries)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), TrustFileName+".tmp-") && strings.Trim(strings.TrimPrefix(e.Name(), TrustFileName+".tmp-"), "0123456789") == "" {
			t.Fatalf("leftover %s kept", e.Name())
		}
	}
}

// A demoted block's cool-down runs on with each lockout only while the block
// still would be demoted; once its successes in the window outnumber its
// lockouts it is learned again. One node locked out once a day does not keep
// a busy site's block out of the known tier.
func TestBusyDemotedBlockIsRelearned(t *testing.T) {
	clk := newFakeClock()
	lm, _, _ := trustLimiter(t, DefaultLimits(), clk)
	lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
	for _, ip := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"} {
		lockOutFor(t, lm, ip)
	}
	if known(lm, "198.51.100.1") {
		t.Fatal("setup: not demoted")
	}
	lm.noteTrusted(ep("198.51.100.2"), trustCauseRegistration)
	if known(lm, "198.51.100.1") {
		t.Fatal("learned again with 2 successes against 3 lockouts")
	}
	lm.noteTrusted(ep("198.51.100.3"), trustCauseRegistration)
	lm.noteTrusted(ep("198.51.100.4"), trustCauseRegistration)
	if !known(lm, "198.51.100.1") {
		t.Fatal("not learned again with 4 successes against 3 lockouts")
	}

	// Demoted again, then a quiet day with one lockout: the cool-down is
	// not extended, as the block no longer would be demoted.
	for i := range 5 {
		lockOutFor(t, lm, fmt.Sprintf("198.51.100.%d", 30+i))
	}
	if known(lm, "198.51.100.1") {
		t.Fatal("setup: not demoted again")
	}
	clk.advance(trustDemoteWindow + time.Hour)
	lockOutFor(t, lm, "198.51.100.250")
	clk.advance(trustCooldown - 2*time.Hour)
	lm.blocks.sweep().run()
	lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
	if !known(lm, "198.51.100.1") {
		t.Fatal("one lockout a day after the demotion extended the cool-down")
	}
}

// The table is bounded: when it is full, the block whose last success is
// oldest makes room; an IPv6 /32 holds at most maxTrustBlocksPer32 blocks,
// its own oldest making room.
func TestTrustTableBounds(t *testing.T) {
	clk := newFakeClock()
	lm, _, lc := trustLimiter(t, DefaultLimits(), clk)
	lm.noteTrusted(ep("2001:db8:ffff::1"), trustCauseCommand) // another /32
	for i := range maxTrustBlocksPer32 + 10 {
		clk.advance(time.Second)
		lm.noteTrusted(ep(fmt.Sprintf("2001:db9:%x::1", i)), trustCauseCommand)
	}
	if !known(lm, "2001:db8:ffff::1") {
		t.Fatal("a block in another /32 was dropped")
	}
	if known(lm, "2001:db9:0::1") || !known(lm, fmt.Sprintf("2001:db9:%x::1", maxTrustBlocksPer32+9)) {
		t.Fatal("the /32's oldest block was not the one dropped")
	}
	if b, _ := lm.blocks.counts(); b != maxTrustBlocksPer32+1 {
		t.Fatalf("%d known, want %d", b, maxTrustBlocksPer32+1)
	}
	lm.blocks.sweep().run()
	if lc.count("address blocks dropped to make room: the table of known blocks, or an IPv6 /32's share of it, is full") != 1 {
		t.Fatal("the drops were not logged")
	}

	// A full table drops old blocks, from a sample, for new ones: of ten
	// thousand new blocks none is dropped while older ones remain.
	lm, _, _ = trustLimiter(t, DefaultLimits(), clk)
	for i := range maxTrustBlocks {
		clk.advance(time.Millisecond)
		lm.noteTrusted(ep(fmt.Sprintf("10.%d.%d.1", i/256, i%256)), trustCauseCommand)
	}
	for i := range 10000 {
		clk.advance(time.Millisecond)
		lm.noteTrusted(ep(fmt.Sprintf("11.%d.%d.1", i/256, i%256)), trustCauseCommand)
	}
	for i := range 10000 {
		if !known(lm, fmt.Sprintf("11.%d.%d.1", i/256, i%256)) {
			t.Fatalf("new block %d was dropped while older ones remained", i)
		}
	}
	if b, _ := lm.blocks.counts(); b != maxTrustBlocks {
		t.Fatalf("%d known, want %d", b, maxTrustBlocks)
	}
}

// At shutdown the broker saves what it learned before WaitBackground
// returns.
func TestShutdownSavesKnownBlocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), TrustFileName)
	srv, err := New(Config{PublicAddress: "127.0.0.1:1", Security: plaintextSec(), Limits: DefaultLimits(), TrustFile: path,
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if !srv.WaitBackground(0) {
		t.Fatal("WaitBackground waited with nothing started")
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv.StartBackground(ctx)
	srv.limits.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
	cancel()
	if !srv.WaitBackground(10 * time.Second) {
		t.Fatal("the background work did not finish")
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "198.51.100.0/24") {
		t.Fatalf("not saved at shutdown: %s %v", data, err)
	}
}
