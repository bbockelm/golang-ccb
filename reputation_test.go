package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/htcondor/cedar/audit"
	htaudit "github.com/htcondor/golang-htcondor/audit"
)

// fakeJournal is an audit.AppRecorder that keeps what it is given.
type fakeJournal struct {
	mu   sync.Mutex
	recs []htaudit.AppEvent
}

func (f *fakeJournal) RecordApp(_ context.Context, e htaudit.AppEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recs = append(f.recs, e)
}

func (f *fakeJournal) all() []htaudit.AppEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]htaudit.AppEvent(nil), f.recs...)
}

// lockouts is the lockout records, leaving out the others -- a block
// becoming known, say -- that the same journal receives.
func (f *fakeJournal) lockouts() []htaudit.AppEvent {
	var out []htaudit.AppEvent
	for _, e := range f.all() {
		if strings.HasPrefix(e.Type, "app.ccb.lockout.") {
			out = append(out, e)
		}
	}
	return out
}

func (f *fakeJournal) of(typ string) []htaudit.AppEvent {
	var out []htaudit.AppEvent
	for _, e := range f.all() {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

func (l *logCatcher) count(msg string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, m := range l.msgs {
		if m == msg {
			n++
		}
	}
	return n
}

// lockoutLimits is the default policy with lockouts in mode.
func lockoutLimits(mode BanMode) Limits {
	l := DefaultLimits()
	l.BanMode = mode
	return l
}

// newRepLimiter is a limiter with a fake journal and a log catcher.
func newRepLimiter(t *testing.T, l Limits) (*limiter, *fakeJournal, *logCatcher) {
	t.Helper()
	lc := &logCatcher{}
	lm, err := newLimiter(l, slog.New(lc))
	if err != nil {
		t.Fatal(err)
	}
	j := &fakeJournal{}
	lm.rep.setJournal(j)
	return lm, j, lc
}

// addrConn is a connection that reports remote as its peer.
type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

func connFrom(ip string) net.Conn {
	return addrConn{remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: 40000}}
}

func authFail(ip string) audit.Event {
	return audit.Event{Type: audit.HandshakeFailed, Outcome: audit.Failure, Reason: audit.ReasonAuthFailed,
		Stage: audit.StageAuthenticate, Peer: ip + ":40000", AuthMethod: "IDTOKENS"}
}

func feed(lm *limiter, e audit.Event, n int) {
	for range n {
		lm.rep.observe(context.Background(), lm, e)
	}
}

func admitted(lm *limiter, ip string) bool {
	release, err := lm.admitConn(connFrom(ip))
	if release != nil {
		release()
	}
	return err == nil
}

func detailInt(t *testing.T, e htaudit.AppEvent, k string) int64 {
	t.Helper()
	switch v := e.Details[k].(type) {
	case int:
		return int64(v)
	case int64:
		return v
	}
	t.Fatalf("%s record has %s = %#v", e.Type, k, e.Details[k])
	return 0
}

// TestPenaltyTable: each audit event the table knows scores on the right
// track at the right weight, and everything else scores nothing.
func TestPenaltyTable(t *testing.T) {
	hf := func(stage audit.Stage, r audit.Reason) audit.Event {
		return audit.Event{Type: audit.HandshakeFailed, Outcome: audit.Failure, Stage: stage, Reason: r}
	}
	denied := func(r audit.Reason, sid string) audit.Event {
		return audit.Event{Type: audit.AuthzDenied, Outcome: audit.Denied, Reason: r, SessionID: sid}
	}
	opening := func(r audit.Reason, b []byte) audit.Event {
		e := hf(audit.StageCommand, r)
		e.Opening = b
		return e
	}
	none := penalty{}
	for _, tc := range []struct {
		name string
		e    audit.Event
		want penalty
	}{
		{"auth_failed", hf(audit.StageAuthenticate, audit.ReasonAuthFailed), penalty{track: trackAuth, reason: "auth_failed", weight: 2}},
		{"key_exchange", hf(audit.StageKeyExchange, audit.ReasonKeyExchange), penalty{track: trackAuth, reason: "key_exchange", weight: 2}},
		{"no common auth", hf(audit.StageNegotiate, audit.ReasonNoCommonAuthMethod), penalty{track: trackAuth, reason: "no_common_auth_method", weight: 1}},
		{"no common crypto", hf(audit.StageNegotiate, audit.ReasonNoCommonCryptoMethod), penalty{track: trackAuth, reason: "no_common_crypto_method", weight: 1}},
		{"auth policy", hf(audit.StageNegotiate, audit.ReasonAuthPolicyMismatch), penalty{track: trackAuth, reason: "auth_policy_mismatch", weight: 1}},
		{"encryption policy", hf(audit.StageNegotiate, audit.ReasonEncryptionPolicyMismatch), penalty{track: trackAuth, reason: "encryption_policy_mismatch", weight: 1}},
		{"no method selected", hf(audit.StageAuthenticate, audit.ReasonNoMethodSelected), penalty{track: trackAuth, reason: "no_method_selected", weight: 1}},
		{"client gave up", hf(audit.StageAuthenticate, audit.ReasonClientGaveUp), penalty{track: trackAuth, reason: "client_gave_up", weight: 1}},
		{"no credential", hf(audit.StageAuthenticate, audit.ReasonNoCredential), penalty{track: trackAuth, reason: "no_credential", weight: 1}},
		{"method unsupported", hf(audit.StageAuthenticate, audit.ReasonMethodUnsupported), penalty{track: trackAuth, reason: "method_unsupported", weight: 1}},
		{"io mid-handshake", hf(audit.StageAuthenticate, audit.ReasonIO), penalty{track: trackAuth, reason: reasonWentAway, weight: 1, saturable: true}},
		{"deadline mid-handshake", hf(audit.StageRequest, audit.ReasonDeadline), penalty{track: trackAuth, reason: reasonWentAway, weight: 1, saturable: true}},
		{"canceled mid-handshake", hf(audit.StageAuthenticate, audit.ReasonCanceled), none},
		{"protocol mid-handshake", hf(audit.StageRequest, audit.ReasonProtocol), none},
		{"key mismatch on resume", audit.Event{Type: audit.SessionResumeFailed, Reason: audit.ReasonKeyMismatch}, penalty{track: trackAuth, reason: "key_mismatch", weight: 2}},
		{"session not found", audit.Event{Type: audit.SessionResumeFailed, Reason: audit.ReasonSessionNotFound}, none},
		{"io mid-resume", audit.Event{Type: audit.SessionResumeFailed, Reason: audit.ReasonIO}, penalty{track: trackAuth, reason: reasonWentAway, weight: 1, saturable: true}},
		{"deadline mid-resume", audit.Event{Type: audit.SessionResumeFailed, Reason: audit.ReasonDeadline}, penalty{track: trackAuth, reason: reasonWentAway, weight: 1, saturable: true}},
		{"unsupported crypto on resume", audit.Event{Type: audit.SessionResumeFailed, Reason: audit.ReasonUnsupportedCrypto}, none},
		{"key mismatch, not resumed", audit.Event{Type: audit.CommandFailed, Reason: audit.ReasonKeyMismatch}, none},
		{"deadline on an auth attempt", audit.Event{Type: audit.AuthAttempt, Outcome: audit.Failure, Reason: audit.ReasonDeadline}, none},
		{"level not granted", denied(audit.ReasonLevelNotGranted, "s1"), penalty{track: trackAuth, reason: "level_not_granted", weight: 2}},
		{"outside limits", denied(audit.ReasonOutsideLimits, "s1"), penalty{track: trackAuth, reason: "outside_limits", weight: 2}},
		{"security level", denied(audit.ReasonSecurityLevel, "s1"), penalty{track: trackAuth, reason: "security_level", weight: 1}},
		{"unknown command after handshake", denied(audit.ReasonCommandNotFound, "s1"), penalty{track: trackAuth, reason: "command_not_found", weight: 1}},
		{"unknown raw command", denied(audit.ReasonCommandNotFound, ""), penalty{track: trackProbe, reason: reasonUnknownCommand, weight: 1}},
		{"handler failed", audit.Event{Type: audit.CommandFailed, Reason: audit.ReasonHandler}, none},
		{"handler canceled", audit.Event{Type: audit.CommandFailed, Reason: audit.ReasonCanceled}, none},
		{"auth attempt failed", audit.Event{Type: audit.AuthAttempt, Outcome: audit.Failure, Reason: audit.ReasonAuthFailed}, none},
		{"allowed", audit.Event{Type: audit.AuthzAllowed, Outcome: audit.Success}, none},
		{"session created", audit.Event{Type: audit.SessionCreated, Outcome: audit.Success}, none},
		{"closed before a byte", hf(audit.StageCommand, audit.ReasonNoData), penalty{track: trackProbe, reason: reasonEmpty, empty: true}},
		{"command unread, canceled", hf(audit.StageCommand, audit.ReasonCanceled), none},
		{"silent to the deadline", opening(audit.ReasonDeadline, nil), penalty{track: trackProbe, reason: reasonSilent, weight: 2}},
		{"a frame, then stalled", opening(audit.ReasonDeadline, []byte{1, 0, 0, 0, 16}), penalty{track: trackProbe, reason: reasonStalled, weight: 1, saturable: true}},
		{"a frame, then failed", opening(audit.ReasonIO, []byte{1, 0, 0, 0, 16}), penalty{track: trackProbe, reason: reasonPartial, weight: 1, saturable: true}},
		{"reset before a byte", opening(audit.ReasonIO, nil), penalty{track: trackProbe, reason: reasonEmpty, empty: true}},
		{"HTTP", opening(audit.ReasonProtocol, []byte("GET / HT")), penalty{track: trackProbe, reason: reasonNonCEDAR, weight: 5, detail: "http"}},
		{"TLS", opening(audit.ReasonProtocol, []byte{0x16, 0x03, 0x01, 0, 0xf8, 1, 0, 0}), penalty{track: trackProbe, reason: reasonNonCEDAR, weight: 5, detail: "tls"}},
		{"SSH", opening(audit.ReasonProtocol, []byte("SSH-2.0-")), penalty{track: trackProbe, reason: reasonNonCEDAR, weight: 5, detail: "ssh"}},
		{"garbage", opening(audit.ReasonProtocol, []byte{0xff, 0xfe, 0, 1}), penalty{track: trackProbe, reason: reasonNonCEDAR, weight: 5, detail: "other"}},
		{"command over the pending limit", opening(audit.ReasonMessageTooLarge, []byte{1, 0, 4, 0, 1}), penalty{track: trackProbe, reason: reasonMessageTooLarge, weight: 5}},
		{"handshake message over the pending limit", hf(audit.StageAuthenticate, audit.ReasonMessageTooLarge), penalty{track: trackProbe, reason: reasonMessageTooLarge, weight: 5}},
		{"resume message over the pending limit", audit.Event{Type: audit.SessionResumeFailed, Reason: audit.ReasonMessageTooLarge}, penalty{track: trackProbe, reason: reasonMessageTooLarge, weight: 5}},
		{"buffer refused for the command", opening(audit.ReasonBufferRefused, []byte{1, 0, 4, 0, 1}), none},
		{"buffer refused mid-handshake", hf(audit.StageAuthenticate, audit.ReasonBufferRefused), none},
	} {
		got, ok := penaltyFor(tc.e)
		if ok != (tc.want != none) {
			t.Errorf("%s: scored=%v, want %v", tc.name, ok, tc.want != none)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestBucketDrainsAndLocksAtBurst: the auth track tolerates 3 rejected
// credentials a minute forever, and locks out a burst of 30.
func TestBucketDrainsAndLocksAtBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, j, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		for range 60 { // an hour at 3 a minute
			feed(lm, authFail("203.0.113.1"), 3)
			time.Sleep(time.Minute)
		}
		if n := lm.rep.lockoutCount(); n != 0 {
			t.Fatalf("3 failures a minute locked out %d sources", n)
		}
		feed(lm, authFail("203.0.113.2"), 29)
		if lm.rep.lockoutCount() != 0 {
			t.Fatal("29 failures (58 units) locked out under a burst of 60")
		}
		feed(lm, authFail("203.0.113.2"), 1)
		if lm.rep.lockoutCount() != 1 {
			t.Fatal("30 failures in a burst did not lock out")
		}
		if admitted(lm, "203.0.113.2") {
			t.Error("a locked-out source was admitted")
		}
		if !admitted(lm, "203.0.113.1") {
			t.Error("a source under its threshold was refused")
		}
		starts := j.of(recordLockoutStart)
		if len(starts) != 1 {
			t.Fatalf("%d start records, want 1", len(starts))
		}
		s := starts[0]
		if s.Subject != "203.0.113.2" || s.Reason != "auth" || s.Outcome != "enforced" {
			t.Errorf("start record %+v", s)
		}
		if got := s.Details["Reasons"].(map[string]any)["auth_failed"]; got != 30 {
			t.Errorf("start record counts auth_failed %v, want 30", got)
		}
		if got := s.Details["Methods"].(map[string]any)["IDTOKENS"]; got != 30 {
			t.Errorf("start record counts IDTOKENS %v, want 30", got)
		}
	})
}

// TestFasterThanDecayEventuallyLocks: 4 failures a minute against a drain of
// 3 a minute fill the bucket at 2 units a minute: locked out after half an
// hour, not before.
func TestFasterThanDecayEventuallyLocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		minutes := 0
		for lm.rep.lockoutCount() == 0 && minutes < 120 {
			feed(lm, authFail("203.0.113.1"), 4)
			time.Sleep(time.Minute)
			minutes++
		}
		if minutes < 25 || minutes > 31 {
			t.Errorf("locked out after %d minutes, want about 28", minutes)
		}
	})
}

// lockoutDurations drives a source through n lockouts on one track, each
// earned as soon as the last ends, and returns their lengths.
func lockoutDurations(t *testing.T, lm *limiter, j *fakeJournal, e audit.Event, perLock, n int) []time.Duration {
	t.Helper()
	var out []time.Duration
	for i := range n {
		feed(lm, e, perLock)
		starts := j.of(recordLockoutStart)
		if len(starts) != i+1 {
			t.Fatalf("lockout %d: %d start records", i+1, len(starts))
		}
		s := starts[i]
		if got := detailInt(t, s, "Strike"); got != int64(i+1) {
			t.Errorf("lockout %d recorded strike %d", i+1, got)
		}
		d := time.Duration(detailInt(t, s, "Duration")) * time.Second
		out = append(out, d)
		time.Sleep(d)
	}
	return out
}

// TestEscalation: each lockout doubles the last, up to the cap.
func TestEscalation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, j, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		got := lockoutDurations(t, lm, j, authFail("203.0.113.1"), 30, 6)
		want := []time.Duration{1, 2, 4, 8, 15, 15}
		for i := range want {
			if got[i] != want[i]*time.Minute {
				t.Errorf("auth lockouts %v, want %v minutes", got, want)
				break
			}
		}
	})
	synctest.Test(t, func(t *testing.T) {
		lm, j, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		got := lockoutDurations(t, lm, j, rawUnknown("203.0.113.1"), 20, 10)
		want := []time.Duration{10, 20, 40, 80, 160, 320, 640, 1280, 1440, 1440}
		for i := range want {
			if got[i] != want[i]*time.Minute {
				t.Errorf("probe lockouts %v, want %v minutes", got, want)
				break
			}
		}
	})
}

func rawUnknown(ip string) audit.Event {
	return audit.Event{Type: audit.AuthzDenied, Outcome: audit.Denied, Reason: audit.ReasonCommandNotFound,
		Peer: ip + ":40000"}
}

// TestStrikeMemory: a source's strikes are forgotten after BanMemory
// without a lockout, and kept within it.
func TestStrikeMemory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, j, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		feed(lm, authFail("203.0.113.1"), 30)
		time.Sleep(time.Minute + 23*time.Hour) // the lockout, then 23h clean
		feed(lm, authFail("203.0.113.1"), 30)
		time.Sleep(2*time.Minute + 24*time.Hour + time.Second) // the second, then a day and a second
		feed(lm, authFail("203.0.113.1"), 30)
		var strikes []int64
		for _, s := range j.of(recordLockoutStart) {
			strikes = append(strikes, detailInt(t, s, "Strike"))
		}
		if fmt.Sprint(strikes) != "[1 2 1]" {
			t.Errorf("strikes %v, want [1 2 1]", strikes)
		}
	})
}

// TestVouches: only a command run as a real, authenticated identity at a
// level above READ vouches for its source.
func TestVouches(t *testing.T) {
	ok := audit.Event{Type: audit.AuthzAllowed, Outcome: audit.Success, Authenticated: true,
		AuthMethod: "IDTOKENS", User: "condor@pool.example", Levels: []string{"DAEMON", "ADVERTISE_STARTD"}}
	with := func(f func(*audit.Event)) audit.Event {
		e := ok
		f(&e)
		return e
	}
	for _, tc := range []struct {
		name string
		e    audit.Event
		want bool
	}{
		{"authenticated daemon", ok, true},
		{"advertise only", with(func(e *audit.Event) { e.Levels = []string{"ADVERTISE_MASTER"} }), true},
		{"anonymous READ", with(func(e *audit.Event) {
			e.Authenticated, e.AuthMethod, e.User, e.Levels = false, "", "unauthenticated@unmapped", []string{"READ"}
		}), false},
		{"authenticated READ", with(func(e *audit.Event) { e.Levels = []string{"READ"} }), false},
		{"ALLOW level", with(func(e *audit.Event) { e.Levels = []string{"ALLOW"} }), false},
		{"no levels", with(func(e *audit.Event) { e.Levels = nil }), false},
		{"not authenticated", with(func(e *audit.Event) { e.Authenticated = false }), false},
		{"unmapped", with(func(e *audit.Event) { e.User = "ssl@unmapped" }), false},
		{"unauthenticated user", with(func(e *audit.Event) { e.User = "unauthenticated@unmapped" }), false},
		{"empty user", with(func(e *audit.Event) { e.User = "" }), false},
		{"anonymous user", with(func(e *audit.Event) { e.User = "anonymous@pool.example" }), false},
		{"unmapped, with an '@' in the name", with(func(e *audit.Event) { e.User = "alice@example.org@unmapped" }), false},
		{"'@' in the name, mapped", with(func(e *audit.Event) { e.User = "alice@example.org@pool.example" }), true},
		{"CLAIMTOBE", with(func(e *audit.Event) { e.AuthMethod = "CLAIMTOBE" }), false},
		{"ANONYMOUS method", with(func(e *audit.Event) { e.AuthMethod = "ANONYMOUS" }), false},
		{"NONE method", with(func(e *audit.Event) { e.AuthMethod = "NONE" }), false},
		{"no method", with(func(e *audit.Event) { e.AuthMethod = "" }), false},
		{"denied", with(func(e *audit.Event) { e.Type, e.Outcome = audit.AuthzDenied, audit.Denied }), false},
		{"allowed but failed outcome", with(func(e *audit.Event) { e.Outcome = audit.Failure }), false},
		{"session created, not a command", with(func(e *audit.Event) { e.Type = audit.SessionCreated }), false},
	} {
		if got := vouches(tc.e); got != tc.want {
			t.Errorf("%s: vouches = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestVouchedSourceIsNeverLockedOut: a registration keeps its source from
// being locked out while it lives and for VouchTime after, noting the would-be
// lockout once an hour.
func TestVouchedSourceIsNeverLockedOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, j, lc := newRepLimiter(t, lockoutLimits(BanEnforce))
		release := lm.rep.registered(ep("203.0.113.1"))
		feed(lm, authFail("203.0.113.1"), 300)
		if lm.rep.lockoutCount() != 0 {
			t.Fatal("a source holding a registration was locked out")
		}
		v := j.of(recordLockoutVouched)
		if len(v) != 1 {
			t.Fatalf("%d vouched records for one source in an hour, want 1", len(v))
		}
		if got := detailInt(t, v[0], "Registrations"); got != 1 {
			t.Errorf("vouched record names %d registrations, want 1", got)
		}
		if n := lc.count("source would be locked out, but is vouched for"); n != 1 {
			t.Errorf("logged the vouched source %d times, want once", n)
		}
		release()
		time.Sleep(59 * time.Minute)
		feed(lm, authFail("203.0.113.1"), 30)
		if lm.rep.lockoutCount() != 0 {
			t.Fatal("locked out within VouchTime of the registration ending")
		}
		if len(j.of(recordLockoutVouched)) != 1 {
			t.Error("noted the vouched source twice within the hour")
		}
		time.Sleep(time.Hour)
		feed(lm, authFail("203.0.113.1"), 30)
		if lm.rep.lockoutCount() != 1 {
			t.Fatal("still immune an hour after VouchTime ran out")
		}
	})
}

// TestAuthenticatedSuccessVouchesAndReadDoesNot: a DAEMON command run as a
// real identity vouches; an anonymous READ command, which a scanner could
// send first, does not.
func TestAuthenticatedSuccessVouchesAndReadDoesNot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		feed(lm, audit.Event{Type: audit.AuthzAllowed, Outcome: audit.Success, Authenticated: true,
			AuthMethod: "IDTOKENS", User: "condor@pool.example", Levels: []string{"DAEMON"},
			Peer: "203.0.113.1:1"}, 1)
		feed(lm, audit.Event{Type: audit.AuthzAllowed, Outcome: audit.Success, User: "unauthenticated@unmapped",
			Levels: []string{"READ"}, Peer: "203.0.113.2:1"}, 1)
		feed(lm, authFail("203.0.113.1"), 30)
		feed(lm, authFail("203.0.113.2"), 30)
		if admitted(lm, "203.0.113.2") {
			t.Error("an anonymous READ success vouched for its source")
		}
		if !admitted(lm, "203.0.113.1") {
			t.Error("an authenticated DAEMON success did not vouch")
		}
	})
}

// TestVouchTimeZeroDisablesVouching: VouchTime 0 makes even a registered
// source lockable.
func TestVouchTimeZeroDisablesVouching(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.Default.VouchTime = 0
		lm, _, _ := newRepLimiter(t, l)
		defer lm.rep.registered(ep("203.0.113.1"))()
		feed(lm, authFail("203.0.113.1"), 30)
		if lm.rep.lockoutCount() != 1 {
			t.Error("VouchTime 0 still vouched for a registered source")
		}
	})
}

// TestOverflowSourceIsNeverLockedOut: past MaxTrackedSources a new source is
// not scored at all, and a live lockout is never evicted to make room.
func TestOverflowSourceIsNeverLockedOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.MaxTrackedSources = 2
		lm, _, lc := newRepLimiter(t, l)
		feed(lm, authFail("203.0.113.1"), 30)
		feed(lm, authFail("203.0.113.2"), 30)
		feed(lm, authFail("203.0.113.3"), 3000)
		if !admitted(lm, "203.0.113.3") {
			t.Error("a source past the tracking limit was locked out")
		}
		if admitted(lm, "203.0.113.1") || admitted(lm, "203.0.113.2") {
			t.Error("a lockout was evicted to make room for an overflow source")
		}
		lm.rep.sweep(time.Now())
		if !lc.saw("lockout scoring skipped sources past the tracking limit; they are counted in their class but never locked out") {
			t.Error("untracked sources were not logged")
		}
	})
}

// TestEvictionDropsALowScore: a full table makes room by dropping an entry
// with a low score, not one near its threshold.
func TestEvictionDropsALowScore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.MaxTrackedSources = 2
		lm, _, _ := newRepLimiter(t, l)
		feed(lm, authFail("203.0.113.1"), 29) // one short of a lockout
		feed(lm, authFail("203.0.113.2"), 1)
		feed(lm, authFail("203.0.113.3"), 1) // evicts .2
		feed(lm, authFail("203.0.113.1"), 1)
		if lm.rep.lockoutCount() != 1 || admitted(lm, "203.0.113.1") {
			t.Error("the near-threshold source was evicted instead of the low one")
		}
	})
}

// TestReconfigLiftsExemptLockouts: a reconfig keeps scores, strikes and
// lockouts, except that a lockout whose source's class now has the track
// off, or whose source is now exempt, lifts at once.
func TestReconfigLiftsExemptLockouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.LimitLoopback = true
		lm, j, _ := newRepLimiter(t, l)
		feed(lm, authFail("203.0.113.1"), 30)
		feed(lm, authFail("198.51.100.1"), 30)
		feed(lm, authFail("127.0.0.1"), 30)
		feed(lm, authFail("192.0.2.1"), 20) // a score, not a lockout

		next := l
		next.LimitLoopback = false
		site := next.Default
		site.AuthLockout.Enabled = false
		next.Classes = []NetworkClass{{Name: "SITE", Networks: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, Limits: site}}
		p, err := compilePolicy(next)
		if err != nil {
			t.Fatal(err)
		}
		lm.setPolicy(p)

		if admitted(lm, "203.0.113.1") {
			t.Error("reconfig lifted a lockout it had no reason to")
		}
		if !admitted(lm, "198.51.100.1") {
			t.Error("a lockout in a class with the track now off was kept")
		}
		lifted := j.of(recordLockoutLifted)
		causes := map[string]string{}
		for _, e := range lifted {
			causes[e.Subject] = e.Details["Cause"].(string)
			if e.Actor != liftedActor {
				t.Errorf("lifted record actor %q", e.Actor)
			}
		}
		if causes["198.51.100.1"] != "track_off" || causes["127.0.0.1"] != "exempt" || len(lifted) != 2 {
			t.Errorf("lifted records %v, want 198.51.100.1 track_off and 127.0.0.1 exempt", causes)
		}
		// The score survives: 10 more failures (20 units on top of 40) lock
		// it out.
		feed(lm, authFail("192.0.2.1"), 10)
		if admitted(lm, "192.0.2.1") {
			t.Error("reconfig cleared a source's score")
		}
		// The strike survives too.
		time.Sleep(time.Minute)
		feed(lm, authFail("203.0.113.1"), 30)
		s := j.of(recordLockoutStart)
		if got := detailInt(t, s[len(s)-1], "Strike"); got != 2 {
			t.Errorf("after a reconfig the next lockout is strike %d, want 2", got)
		}
	})
}

// TestReconfigToOffLiftsEverything: turning lockouts off refuses nothing
// from then on.
func TestReconfigToOffLiftsEverything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, j, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		feed(lm, authFail("203.0.113.1"), 30)
		p, err := compilePolicy(Limits{})
		if err != nil {
			t.Fatal(err)
		}
		lm.setPolicy(p)
		if !admitted(lm, "203.0.113.1") || len(j.of(recordLockoutLifted)) != 1 {
			t.Error("turning lockouts off did not lift the lockout")
		}
	})
}

// TestObserveMode: observe mode refuses nothing, but logs and journals what
// it would have done, including what it would have refused, in exactly two
// records.
func TestObserveMode(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, j, lc := newRepLimiter(t, lockoutLimits(BanObserve))
		feed(lm, authFail("203.0.113.1"), 30)
		for range 500 {
			if !admitted(lm, "203.0.113.1") {
				t.Fatal("observe mode refused a connection")
			}
			// Its failures go on, and do not start another lockout or extend
			// this one.
			feed(lm, authFail("203.0.113.1"), 1)
		}
		if !lc.saw("source would be locked out (observe mode)") {
			t.Error("observe mode did not log the would-be lockout")
		}
		time.Sleep(time.Minute)
		lm.rep.sweep(time.Now())
		recs := j.all()
		if len(recs) != 2 {
			t.Fatalf("%d records, want a start and an end", len(recs))
		}
		if recs[0].Type != recordLockoutStart || recs[0].Outcome != "observed" || recs[0].Details["Mode"] != "observe" {
			t.Errorf("start record %+v", recs[0])
		}
		if recs[1].Type != recordLockoutEnd || recs[1].Outcome != "observed" || detailInt(t, recs[1], "Refused") != 500 {
			t.Errorf("end record %+v, want 500 would-be refusals", recs[1])
		}
	})
}

// TestRetriesNeverExtendALockout: a locked-out source hammering the broker
// is refused without a token or a pending slot, its lockout ends when it was
// going to, and the whole episode is two journal records.
func TestRetriesNeverExtendALockout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, j, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		feed(lm, authFail("203.0.113.1"), 30)
		refused := 0
		for range 3000 {
			release, err := lm.admitConn(connFrom("203.0.113.1"))
			var le *LimitError
			if !errors.As(err, &le) || le.Scope != scopeLockedOut || le.Track != "auth" {
				t.Fatalf("admitConn = %v, want a lockout refusal", err)
			}
			if release != nil {
				t.Fatal("a refused connection holds a pending slot")
			}
			refused++
		}
		time.Sleep(time.Minute)
		if !admitted(lm, "203.0.113.1") {
			t.Error("the lockout outlasted its minute")
		}
		recs := j.all()
		if len(recs) != 2 || recs[1].Type != recordLockoutEnd || detailInt(t, recs[1], "Refused") != int64(refused) {
			t.Errorf("records %+v, want start and end with Refused=%d", recs, refused)
		}
		if lm.counts[countKey{kind: kindPending, scope: scopeSource, class: defaultClassName, source: "203.0.113.1"}] != 0 {
			t.Error("pending count leaked")
		}
	})
}

// TestRateLimitRefusalsNeverScore: refusals by the rate limits themselves
// add nothing, however many.
func TestRateLimitRefusalsNeverScore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.Default.Connect = Rate{PerSecond: 0.001, Burst: 1}
		l.Default.EmptyConnectionWeight = 1000 // anything that did score would lock out
		lm, _, _ := newRepLimiter(t, l)
		for range 10000 {
			_, _ = lm.admitConn(connFrom("203.0.113.1"))
		}
		if lm.rep.lockoutCount() != 0 || len(lm.rep.sources) != 0 {
			t.Error("rate-limit refusals were scored")
		}
	})
}

// TestUnattributedSourcesNeverScore: carriers, loopback and connections
// the broker trusts are never scored per source.
func TestUnattributedSourcesNeverScore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		lm.rep.score(endpoint{addr: netip.MustParseAddr("203.0.113.1"), noSource: true},
			penalty{track: trackAuth, reason: "x", weight: 1000})
		feed(lm, authFail("127.0.0.1"), 1000)
		lm.rep.score(lm.endpointOf(nil), penalty{track: trackAuth, reason: "x", weight: 1000})
		c := connFrom("203.0.113.9")
		lm.trust(c)
		lm.rep.score(lm.endpointOf(c), penalty{track: trackAuth, reason: "x", weight: 1000})
		if lm.rep.lockoutCount() != 0 || len(lm.rep.sources) != 0 {
			t.Error("an unattributed source was scored")
		}
		if got := lm.rep.classScores[defaultClassName][trackAuth]; got != 1000 {
			t.Errorf("class total %d, want the carrier's 1000", got)
		}
	})
}

// TestSaturationSuppressesCutOffHandshakes: after a source hits its pending
// cap, handshakes cut off part-way score nothing for a minute, while silence
// still does.
func TestSaturationSuppressesCutOffHandshakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.Default.MaxPending = 1
		lm, _, _ := newRepLimiter(t, l)
		hold, err := lm.admitConn(connFrom("203.0.113.1"))
		if err != nil {
			t.Fatal(err)
		}
		if admitted(lm, "203.0.113.1") {
			t.Fatal("pending cap did not refuse")
		}
		hold()
		wentAway := audit.Event{Type: audit.HandshakeFailed, Stage: audit.StageAuthenticate, Reason: audit.ReasonIO,
			Peer: "203.0.113.1:40000"}
		feed(lm, wentAway, 1000)
		if lm.rep.lockoutCount() != 0 {
			t.Fatal("cut-off handshakes scored while the source was at its pending cap")
		}
		time.Sleep(time.Minute)
		feed(lm, wentAway, 60)
		if lm.rep.lockoutCount() != 1 {
			t.Error("cut-off handshakes did not score once the minute had passed")
		}
	})
}

// TestBrokerSaturationSuppressesCutOffHandshakes: likewise while the
// broker's own pending connections are high.
func TestBrokerSaturationSuppressesCutOffHandshakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		busy := true
		lm.rep.setSaturated(func(endpoint) bool { return busy })
		p := penalty{track: trackAuth, reason: reasonWentAway, weight: 1, saturable: true}
		for range 100 {
			lm.rep.score(ep("203.0.113.1"), p)
		}
		if lm.rep.lockoutCount() != 0 {
			t.Fatal("scored while the broker was saturated")
		}
		lm.rep.score(ep("203.0.113.1"), penalty{track: trackProbe, reason: reasonSilent, weight: 20})
		if lm.rep.lockoutCount() != 1 {
			t.Error("silence was excused by saturation")
		}
	})
}

// TestMaxBannedSources: past the cap a new lockout is logged and not
// enforced.
func TestMaxBannedSources(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.MaxBannedSources = 1
		lm, j, lc := newRepLimiter(t, l)
		feed(lm, authFail("203.0.113.1"), 30)
		feed(lm, authFail("203.0.113.2"), 30)
		if admitted(lm, "203.0.113.1") || !admitted(lm, "203.0.113.2") {
			t.Error("the lockout cap was not applied")
		}
		if len(j.of(recordLockoutStart)) != 1 {
			t.Error("an unenforced lockout was journaled")
		}
		lm.rep.sweep(time.Now())
		if !lc.saw("lockouts not enforced: the lockout table is full") {
			t.Error("unenforced lockouts were not logged")
		}
	})
}

// TestTrackOffScoresNothing: a class with a track off is never locked out
// on it.
func TestTrackOffScoresNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.Default.AuthLockout.Enabled = false
		lm, _, _ := newRepLimiter(t, l)
		feed(lm, authFail("203.0.113.1"), 1000)
		feed(lm, rawUnknown("203.0.113.2"), 20)
		if !admitted(lm, "203.0.113.1") || admitted(lm, "203.0.113.2") {
			t.Error("turning the auth track off did not turn only it off")
		}
	})
}

// TestLockoutRefusalsSummarisedByTrack: lockout refusals join the minute's
// refusal summary, one line per track.
func TestLockoutRefusalsSummarisedByTrack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, _, lc := newRepLimiter(t, lockoutLimits(BanEnforce))
		feed(lm, authFail("203.0.113.1"), 30)
		feed(lm, rawUnknown("203.0.113.2"), 20)
		for range 10 {
			admitted(lm, "203.0.113.1")
			admitted(lm, "203.0.113.2")
		}
		lm.refusals.flush()
		var tracks []string
		lc.mu.Lock()
		for _, line := range lc.lines {
			if strings.HasPrefix(line, "rate limit refusals ") && strings.Contains(line, "scope=locked-out") {
				for _, f := range strings.Fields(line) {
					if v, ok := strings.CutPrefix(f, "track="); ok {
						tracks = append(tracks, v)
					}
				}
			}
		}
		lc.mu.Unlock()
		if len(tracks) != 2 {
			lc.dump(t, "limiter")
			t.Errorf("summary tracks %v, want one line each for auth and probe", tracks)
		}
	})
}

// TestLockoutKnobs: the lockout knobs parse, per class, and a class takes
// the default class's values.
func TestLockoutKnobs(t *testing.T) {
	got, err := LimitsFromConfig(mapConfig(map[string]string{
		"CCB_LIMIT_BAN_MODE":                  "Enforce",
		"CCB_LIMIT_BAN_MEMORY":                "3600",
		"CCB_LIMIT_MAX_BANNED_SOURCES":        "7",
		"CCB_LIMIT_PROBE_WEIGHT_EMPTY":        "1",
		"CCB_LIMIT_AUTH_BAN_TIME":             "30",
		"CCB_LIMIT_CLASSES":                   "campus",
		"CCB_LIMIT_CAMPUS_NETWORKS":           "10.0.0.0/8",
		"CCB_LIMIT_CAMPUS_AUTH_BAN":           "false",
		"CCB_LIMIT_CAMPUS_PROBE_BAN_TIME":     "60",
		"CCB_LIMIT_CAMPUS_VOUCH_TIME":         "0",
		"CCB_LIMIT_CAMPUS_PROBE_WEIGHT_EMPTY": "0",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got.BanMode != BanEnforce || got.BanMemory != time.Hour || got.MaxBannedSources != 7 {
		t.Errorf("broker-wide lockout knobs: %+v", got)
	}
	d, c := got.Default, got.Classes[0].Limits
	if d.EmptyConnectionWeight != 1 || d.AuthLockout.BanTime != 30*time.Second || !d.AuthLockout.Enabled {
		t.Errorf("default class %+v", d)
	}
	if c.AuthLockout.Enabled || c.AuthLockout.BanTime != 30*time.Second || c.ProbeLockout.BanTime != time.Minute ||
		c.VouchTime != 0 || c.EmptyConnectionWeight != 0 || c.ProbeLockout.PenaltyBurst != 20 {
		t.Errorf("class %+v", c)
	}
	for _, bad := range []map[string]string{
		{"CCB_LIMIT_BAN_MODE": "sometimes"},
		{"CCB_LIMIT_AUTH_PENALTY_DECAY": "0"},
		{"CCB_LIMIT_PROBE_PENALTY_BURST": "0"},
		{"CCB_LIMIT_AUTH_BAN_TIME": "1000"}, // longer than its maximum
		{"CCB_LIMIT_PROBE_BAN": "maybe"},
		{"CCB_LIMIT_CLASSES": "probe", "CCB_LIMIT_PROBE_NETWORKS": "10.0.0.0/8"},
		{"CCB_LIMIT_CLASSES": "AUTH", "CCB_LIMIT_AUTH_NETWORKS": "10.0.0.0/8"},
		{"CCB_LIMIT_CLASSES": "Ban", "CCB_LIMIT_BAN_NETWORKS": "10.0.0.0/8"},
		{"CCB_LIMIT_CLASSES": "VOUCH", "CCB_LIMIT_VOUCH_NETWORKS": "10.0.0.0/8"},
	} {
		if _, err := LimitsFromConfig(mapConfig(bad)); err == nil {
			t.Errorf("%v was accepted", bad)
		}
	}
	for _, k := range classDurationKnobs {
		// Ban times of a minute, so that any maximum set to two is valid.
		cfg := map[string]string{"CCB_LIMIT_PROBE_BAN_TIME": "60", "CCB_LIMIT_AUTH_BAN_TIME": "60", k.name: "120"}
		l, err := LimitsFromConfig(mapConfig(cfg))
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		if *k.field(&l.Default) != 2*time.Minute {
			t.Errorf("%s did not set its field", k.name)
		}
	}
	for _, k := range classBoolKnobs {
		l, err := LimitsFromConfig(mapConfig(map[string]string{k.name: "false"}))
		if err != nil || *k.field(&l.Default) {
			t.Errorf("%s did not set its field (%v)", k.name, err)
		}
	}
}

// TestDefaultIsEnforce: lockouts are enforced unless configured otherwise.
func TestDefaultIsEnforce(t *testing.T) {
	l, err := LimitsFromConfig(mapConfig(nil))
	if err != nil || l.BanMode != BanEnforce {
		t.Errorf("default ban mode %q (%v), want enforce", l.BanMode, err)
	}
}

func v6Fail(ip string) audit.Event {
	e := authFail(ip)
	e.Peer = "[" + ip + "]:40000"
	return e
}

// TestLockoutsAreJudgedWithinTheirClass: a source's score, lockout and
// vouching belong to its class. An address in a class of its own is not
// refused, scored or vouched for by a neighbour in another class that masks
// to the same prefix.
func TestLockoutsAreJudgedWithinTheirClass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		off := l.Default
		off.ProbeLockout.Enabled, off.AuthLockout.Enabled = false, false
		l.Classes = []NetworkClass{
			{Name: "HEALTH", Networks: []netip.Prefix{netip.MustParsePrefix("2001:db8::5/128")}, Limits: off},
			{Name: "OWN", Networks: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::5/128")}, Limits: l.Default},
		}
		lm, j, _ := newRepLimiter(t, l)
		feed(lm, v6Fail("2001:db8::1"), 30)
		if admitted(lm, "2001:db8::1") {
			t.Fatal("setup: the DEFAULT source was not locked out")
		}
		if !admitted(lm, "2001:db8::5") {
			t.Error("an address in a class with its tracks off was refused by a DEFAULT neighbour's lockout")
		}
		if s := j.of(recordLockoutStart); len(s) != 1 || s[0].Subject != "2001:db8::/64" || s[0].Details["Class"] != defaultClassName {
			t.Errorf("start records %+v", s)
		}

		// A registration in OWN does not vouch for its DEFAULT neighbour, and
		// the neighbour's failures do not count against OWN.
		defer lm.rep.registered(ep("2001:db8:1::5"))()
		feed(lm, v6Fail("2001:db8:1::1"), 30)
		if admitted(lm, "2001:db8:1::1") {
			t.Error("a registration in another class vouched for a DEFAULT source")
		}
		if !admitted(lm, "2001:db8:1::5") {
			t.Error("a DEFAULT source's lockout refused an address in OWN")
		}
	})
}

// TestReconfigWideningPrefixMergesLockouts: two lockouts that a wider prefix
// puts on one source become one, the longer, and the other is recorded as
// lifted, so every start still has an end.
func TestReconfigWideningPrefixMergesLockouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		lm, j, _ := newRepLimiter(t, l)
		feed(lm, v6Fail("2001:db8:0:1::1"), 30)
		time.Sleep(30 * time.Second)
		feed(lm, v6Fail("2001:db8:0:2::1"), 30)
		next := l
		next.Default.SourcePrefixV6 = 48
		p, err := compilePolicy(next)
		if err != nil {
			t.Fatal(err)
		}
		lm.setPolicy(p)
		if n := lm.rep.lockoutCount(); n != 1 {
			t.Fatalf("%d lockouts after widening the prefix, want 1", n)
		}
		lifted := j.of(recordLockoutLifted)
		if len(lifted) != 1 || lifted[0].Subject != "2001:db8:0:1::/64" || lifted[0].Details["Cause"] != "rekeyed" {
			t.Errorf("lifted records %+v, want the shorter lockout, rekeyed", lifted)
		}
		if admitted(lm, "2001:db8:0:3::1") {
			t.Error("the merged lockout does not cover the wider source")
		}
		time.Sleep(31 * time.Second) // past the first lockout's minute, within the second's
		if admitted(lm, "2001:db8:0:3::1") {
			t.Error("the merged lockout kept the shorter of the two")
		}
		time.Sleep(time.Minute)
		lm.rep.sweep(time.Now())
		starts, closed := len(j.of(recordLockoutStart)), len(j.of(recordLockoutEnd))+len(lifted)
		if starts != 2 || closed != 2 {
			t.Errorf("%d starts and %d ends or lifts, want 2 and 2", starts, closed)
		}
	})
}

// TestReconfigMovesSourceState: a reconfig that changes a source's key
// takes its registrations, vouching and strikes to the new key, and a
// registration released after it releases the new one.
func TestReconfigMovesSourceState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		lm, j, _ := newRepLimiter(t, l)
		release := lm.rep.registered(ep("198.51.100.7"))
		feed(lm, authFail("203.0.113.1"), 30) // strike 1
		time.Sleep(time.Minute)

		next := l
		next.Default.SourcePrefixV4 = 24
		p, err := compilePolicy(next)
		if err != nil {
			t.Fatal(err)
		}
		lm.setPolicy(p)

		feed(lm, authFail("198.51.100.7"), 30)
		if !admitted(lm, "198.51.100.7") {
			t.Error("a source with a live registration was locked out after its key changed")
		}
		feed(lm, authFail("203.0.113.9"), 30)
		s := j.of(recordLockoutStart)
		if got := detailInt(t, s[len(s)-1], "Strike"); got != 2 || s[len(s)-1].Subject != "203.0.113.0/24" {
			t.Errorf("the lockout after the reconfig is strike %d on %s, want 2 on 203.0.113.0/24", got, s[len(s)-1].Subject)
		}

		// Releasing the registration ends its vouching an hour later; a
		// release that missed the moved entry would vouch forever.
		release()
		time.Sleep(time.Hour + time.Minute)
		feed(lm, authFail("198.51.100.7"), 30)
		if admitted(lm, "198.51.100.7") {
			t.Error("the registration's release did not reach the source's new key")
		}
	})
}

// TestModeSwitchAppliesToLiveLockouts: switching to enforce enforces a
// lockout observed before it, at once; switching to observe stops enforcing
// one; and an end record reports the mode in force when it ended.
func TestModeSwitchAppliesToLiveLockouts(t *testing.T) {
	setMode := func(t *testing.T, lm *limiter, m BanMode) {
		l := lm.policy().limits
		l.BanMode = m
		p, err := compilePolicy(l)
		if err != nil {
			t.Fatal(err)
		}
		lm.setPolicy(p)
	}
	synctest.Test(t, func(t *testing.T) {
		lm, j, _ := newRepLimiter(t, lockoutLimits(BanObserve))
		feed(lm, rawUnknown("203.0.113.1"), 20)
		setMode(t, lm, BanEnforce)
		if admitted(lm, "203.0.113.1") {
			t.Error("an observed lockout was not enforced after switching to enforce")
		}
		time.Sleep(10 * time.Minute)
		lm.rep.sweep(time.Now())
		if e := j.of(recordLockoutEnd); len(e) != 1 || e[0].Outcome != "enforced" || e[0].Details["Mode"] != "enforce" {
			t.Errorf("end records %+v, want enforced", e)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		lm, j, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		feed(lm, rawUnknown("203.0.113.1"), 20)
		setMode(t, lm, BanObserve)
		if !admitted(lm, "203.0.113.1") {
			t.Error("a lockout was still enforced after switching to observe")
		}
		time.Sleep(10 * time.Minute)
		lm.rep.sweep(time.Now())
		if e := j.of(recordLockoutEnd); len(e) != 1 || e[0].Outcome != "observed" || e[0].Details["Mode"] != "observe" {
			t.Errorf("end records %+v, want observed", e)
		}
	})
}

// TestEvictionKeepsStrikes: a full table does not evict a source whose
// lockout count is still remembered, so a flood of new addresses cannot
// reset a scanner's escalation.
func TestEvictionKeepsStrikes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.MaxTrackedSources = 2
		lm, j, _ := newRepLimiter(t, l)
		feed(lm, rawUnknown("203.0.113.1"), 20) // strike 1, 10 minutes
		time.Sleep(11 * time.Minute)
		lm.rep.sweep(time.Now())
		for i := 2; i < 50; i++ {
			feed(lm, rawUnknown(fmt.Sprintf("203.0.113.%d", i)), 1)
		}
		feed(lm, rawUnknown("203.0.113.1"), 20)
		s := j.of(recordLockoutStart)
		if got := detailInt(t, s[len(s)-1], "Strike"); got != 2 {
			t.Errorf("the scanner's next lockout is strike %d after a flood of new sources, want 2", got)
		}
	})
}

// TestBanDurationSaturates: doubling stops at the maximum rather than
// overflowing, however large the maximum or the strike count.
func TestBanDurationSaturates(t *testing.T) {
	lk := Lockout{Enabled: true, PenaltyBurst: 1, PenaltyDecay: time.Second, BanTime: time.Hour, MaxBanTime: math.MaxInt64}
	for _, strike := range []int{1, 30, 40, 64, 1000} {
		if d := banDuration(lk, strike); d < time.Hour {
			t.Errorf("strike %d: %v", strike, d)
		}
	}
	if d := banDuration(lk, 1000); d != math.MaxInt64 {
		t.Errorf("strike 1000: %v, want the maximum", d)
	}
}

// TestUnknownReverseConnectIsSaturable: a late reverse connect may be the
// broker's own slowness, so it is excused while the broker is saturated.
func TestUnknownReverseConnectIsSaturable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lm, _, _ := newRepLimiter(t, lockoutLimits(BanEnforce))
		lm.rep.setSaturated(func(endpoint) bool { return true })
		for range 100 {
			lm.rep.score(ep("203.0.113.1"), unknownReversePenalty)
		}
		if lm.rep.lockoutCount() != 0 {
			t.Error("unknown reverse connects were scored while the broker was saturated")
		}
	})
}
