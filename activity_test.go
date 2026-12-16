package ccbserver

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/htcondor/cedar/ccb"
)

// testActivity is an activity on a clock the test moves.
func testActivity(t *testing.T) (a *activity, pass func(time.Duration)) {
	t.Helper()
	p, err := compilePolicy(DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	return newActivity(p, func() time.Time { return now }), func(d time.Duration) { now = now.Add(d) }
}

func epAt(s string) endpoint { return endpoint{addr: netip.MustParseAddr(s)} }

// useOf is the source named key in a snapshot; "" is the one with no address.
func useOf(t *testing.T, a *activity, key string) activityUse {
	t.Helper()
	var want netip.Prefix
	if key != "" {
		want = netip.MustParsePrefix(key)
	}
	for _, u := range a.snapshot().sources {
		if u.key == want {
			return u
		}
	}
	t.Fatalf("no source %q", key)
	return activityUse{}
}

// TestActivityCountsTheLastMinute: registrations, drops, requests and
// refusals are counted for a minute and then are not; daemons stay counted
// while they are connected, and reasons after.
func TestActivityCountsTheLastMinute(t *testing.T) {
	a, pass := testActivity(t)
	const key = "192.0.2.1/32"
	ep := epAt("192.0.2.1")
	drop := a.registered(ep)
	a.registered(ep)
	a.request(ep)
	a.refused(&LimitError{What: "connect", Scope: "per-source", Source: "192.0.2.1"})
	pass(30 * time.Second)
	drop("connection reset")

	want := activityCounts{registrations: 2, drops: 1, requests: 1, refusals: 1}
	for _, u := range []activityUse{useOf(t, a, key), a.snapshot().total} {
		if u.minute != want || u.live != 1 {
			t.Errorf("after 30 s: %+v with %d live, want %+v with 1", u.minute, u.live, want)
		}
	}
	pass(40 * time.Second)
	if u := useOf(t, a, key); u.minute != (activityCounts{drops: 1}) {
		t.Errorf("after 70 s: %+v, want the drop alone", u.minute)
	}
	// Longer than the ring covers.
	pass(time.Hour)
	u := useOf(t, a, key)
	if u.minute != (activityCounts{}) || u.live != 1 {
		t.Errorf("an hour later: %+v with %d live, want nothing with 1", u.minute, u.live)
	}
	if topReason(u.drops) != "connection reset" || topReason(u.refus) != "connect, per-source" {
		t.Errorf("reasons %q %q", topReason(u.drops), topReason(u.refus))
	}
}

// TestActivityRelayRates: a running relay's bytes are up for the end that
// sent them and down for the other; for the broker, up is what daemons sent,
// whichever end of the relay they are.
func TestActivityRelayRates(t *testing.T) {
	const toDaemon, fromDaemon = 10_000, 50_000
	for _, outbound := range []bool{false, true} {
		t.Run(fmt.Sprintf("outbound=%t", outbound), func(t *testing.T) {
			a, pass := testActivity(t)
			daemon, other := epAt("192.0.2.1"), epAt("198.51.100.1")
			pass(time.Minute) // past the first slots, which average over less
			var n relayBytes
			var end func()
			if outbound {
				end = a.relayStarted(daemon, other, true, &n)
			} else {
				end = a.relayStarted(other, daemon, false, &n)
			}
			up, down := &n.toRequester, &n.toTarget
			if outbound {
				up, down = down, up
			}
			up.Store(fromDaemon)
			down.Store(toDaemon)
			a.snapshot() // counts them in this slot
			pass(activityQuantum)

			check := func(what string, u activityUse, up, down float64) {
				t.Helper()
				if u.up != up || u.down != down {
					t.Errorf("%s: up %v down %v, want %v and %v", what, u.up, u.down, up, down)
				}
			}
			check("daemon", useOf(t, a, "192.0.2.1/32"), fromDaemon/10, toDaemon/10)
			check("other end", useOf(t, a, "198.51.100.1/32"), toDaemon/10, fromDaemon/10)
			check("total", a.snapshot().total, fromDaemon/10, toDaemon/10)
			if u := useOf(t, a, "192.0.2.1/32"); u.relaying != 1 {
				t.Errorf("%d relays, want 1", u.relaying)
			}

			// The bytes since the last sample are counted as it ends, once.
			up.Add(1000)
			end()
			pass(2 * activityQuantum)
			check("daemon after the end", useOf(t, a, "192.0.2.1/32"), 100, 0)
			pass(2 * activityQuantum)
			check("daemon once idle", useOf(t, a, "192.0.2.1/32"), 0, 0)
			if s := a.snapshot(); s.total.relaying != 0 || useOf(t, a, "192.0.2.1/32").relaying != 0 || len(a.relays) != 0 {
				t.Error("the relay is still counted after it ended")
			}
		})
	}
}

// TestActivityRelayWithinAnAddress: a relay between two daemons behind one
// address is one relay of it, and its bytes are both up and down.
func TestActivityRelayWithinAnAddress(t *testing.T) {
	a, _ := testActivity(t)
	var n relayBytes
	end := a.relayStarted(epAt("192.0.2.1"), epAt("192.0.2.1"), false, &n)
	n.toTarget.Store(1000)
	u := useOf(t, a, "192.0.2.1/32") // in the first second: a rate over one second
	if u.relaying != 1 || u.up != 1000 || u.down != 1000 {
		t.Errorf("relays %d up %v down %v, want 1 1000 1000", u.relaying, u.up, u.down)
	}
	end()
	if u := useOf(t, a, "192.0.2.1/32"); u.relaying != 0 {
		t.Errorf("%d relays after it ended", u.relaying)
	}
}

// TestActivityBounded: a flood of addresses that only connect does not grow
// the table past its cap, push out an address with daemons, or, while there
// is one of their own to forget, one that had some.
func TestActivityBounded(t *testing.T) {
	a, pass := testActivity(t)
	a.max = evictSample // the sample is then the whole table
	a.registered(epAt("192.0.2.1"))
	a.registered(epAt("192.0.2.2"))("connection reset")
	pass(time.Second)
	const flood = 1000
	for i := range flood {
		a.refused(&LimitError{What: "connect", Scope: "per-source", Source: fmt.Sprintf("10.0.%d.%d", i/256, i%256)})
	}
	if n := len(a.sources); n != a.max {
		t.Errorf("%d addresses kept, want %d", n, a.max)
	}
	useOf(t, a, "192.0.2.1/32")
	useOf(t, a, "192.0.2.2/32")
	if got := a.snapshot().total.minute.refusals; got != flood {
		t.Errorf("total refusals %d, want %d", got, flood)
	}

	// With every address holding something open, the next is not tracked.
	b, _ := testActivity(t)
	b.max = 2
	b.registered(epAt("192.0.2.1"))
	b.registered(epAt("192.0.2.2"))
	drop := b.registered(epAt("192.0.2.3"))
	if s := b.snapshot(); len(s.sources) != 2 || s.untracked.live != 1 || s.total.live != 3 {
		t.Errorf("%d sources, %d untracked, %d in all; want 2 1 3", len(s.sources), s.untracked.live, s.total.live)
	}
	drop("x")
	if s := b.snapshot(); s.untracked.live != 0 || s.total.live != 2 {
		t.Errorf("after the drop %d untracked, %d in all; want 0 2", s.untracked.live, s.total.live)
	}
}

// TestActivityReasonsBounded: however many different reasons there are, a
// fixed number are kept and the rest counted together.
func TestActivityReasonsBounded(t *testing.T) {
	var rs []reasonCount
	for i := range 100 {
		rs = addReason(rs, fmt.Sprint(i))
	}
	if len(rs) != maxActivityReasons+1 || topReason(rs) != otherReason || rs[maxActivityReasons].n != 100-maxActivityReasons {
		t.Errorf("kept %+v", rs)
	}
}

// TestActivityForgetsIdle: an address with nothing open is forgotten after
// activityIdle; one with a daemon is not.
func TestActivityForgetsIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, err := compilePolicy(DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		a := newActivity(p, nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go a.run(ctx)
		a.registered(epAt("192.0.2.1"))
		a.request(epAt("192.0.2.2"))
		time.Sleep(activityIdle - time.Minute)
		if n := len(a.snapshot().sources); n != 2 {
			t.Fatalf("%d addresses before the idle time, want 2", n)
		}
		time.Sleep(2*time.Minute + time.Second)
		if s := a.snapshot().sources; len(s) != 1 || s[0].key.String() != "192.0.2.1/32" {
			t.Fatalf("after the idle time: %+v, want 192.0.2.1 alone", s)
		}
	})
}

// activityServer is a Server with limits l and nothing served.
func activityServer(t *testing.T, l Limits) *Server {
	t.Helper()
	s, err := New(Config{PublicAddress: "broker.example:9618", Security: plaintextSec(), Limits: l})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rowNames(rep ActivityReport) []string {
	out := []string{}
	for _, r := range rep.Rows {
		out = append(out, fmt.Sprintf("%s=%d/%d", r.Name, r.Daemons, r.Addresses))
	}
	return out
}

// TestActivityGroups: the same addresses as rows of each kind.
func TestActivityGroups(t *testing.T) {
	l := asnLimits(t, asnTestData,
		NetworkClass{Name: "CAMPUS", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}})
	s := activityServer(t, l)
	orgs, err := ParseASNOrgTable("orgs", strings.NewReader(
		"# format:org_id|changed|org_name|country|source\nX|20200101|Example University|US|ARIN\n"+
			"# format:aut|changed|aut_name|org_id|opaque_id|source\n64500|20200101|EX|X||ARIN\n"))
	if err != nil {
		t.Fatal(err)
	}
	s.limits.rep.orgs.Store(orgs)
	for addr, n := range map[string]int{
		"192.0.2.1": 4, "192.0.2.2": 3, "198.51.100.1": 2,
		// One source: a /64.
		"2001:db8::1": 1, "2001:db8::2": 1,
		"100.64.0.1": 1,
	} {
		for range n {
			s.activity.registered(epAt(addr))
		}
	}
	s.activity.registered(endpoint{noSource: true})
	for _, tc := range []struct {
		by   ActivityGroup
		want []string
	}{
		{"", []string{"192.0.2.1=4/1", "192.0.2.2=3/1", "198.51.100.1=2/1", "2001:db8::/64=2/1", "(no address)=1/1", "100.64.0.1=1/1"}},
		{ByNetwork, []string{"192.0.2.0/24=7/2", "198.51.100.0/24=2/1", "2001:db8::/48=2/1", "(no address)=1/1", "100.64.0.0/24=1/1"}},
		{ByASN, []string{"AS64500 Example University (US)=9/3", "AS64502=2/1", "(no AS)=1/1", "(no address)=1/1"}},
		{ByClass, []string{"CAMPUS=7/2", "DEFAULT=6/4"}},
	} {
		rep, err := s.Activity(ActivityQuery{By: tc.by})
		if err != nil {
			t.Fatal(err)
		}
		if got := rowNames(rep); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("by %q:\n got %q\nwant %q", tc.by, got, tc.want)
		}
		if rep.Total.Daemons != 13 || rep.Total.Addresses != 6 || rep.Note != "" {
			t.Errorf("by %q: total %+v, note %q", tc.by, rep.Total, rep.Note)
		}
	}

	rep, err := s.Activity(ActivityQuery{Sort: "name", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rowNames(rep), []string{"(no address)=1/1", "100.64.0.1=1/1"}; !reflect.DeepEqual(got, want) || rep.RowCount != 6 {
		t.Errorf("by name, two rows: %q of %d, want %q of 6", got, rep.RowCount, want)
	}
	for _, q := range []ActivityQuery{{By: "planet"}, {Sort: "height"}, {Limit: -1}, {CCBID: "x"}} {
		if _, err := s.Activity(q); err == nil {
			t.Errorf("%+v was answered", q)
		}
	}
}

// TestActivityNoASNTable: grouping by AS without a table says why there is
// one row.
func TestActivityNoASNTable(t *testing.T) {
	s := activityServer(t, DefaultLimits())
	s.activity.registered(epAt("192.0.2.1"))
	rep, err := s.Activity(ActivityQuery{By: ByASN})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Note == "" || !reflect.DeepEqual(rowNames(rep), []string{"(no AS)=1/1"}) {
		t.Errorf("rows %q, note %q", rowNames(rep), rep.Note)
	}
}

// TestActivitySorts: each column sorts by its own value.
func TestActivitySorts(t *testing.T) {
	rows := map[string]ActivityRow{
		"daemons": {Daemons: 1}, "relays": {Relays: 1}, "registrations": {Registrations: 1}, "drops": {Drops: 1},
		"requests": {Requests: 1}, "refusals": {Refusals: 1}, "up": {Up: 1}, "down": {Down: 1}, "locked": {WouldLockOut: 1},
	}
	var all []ActivityRow
	for name, r := range rows {
		r.Name = name
		all = append(all, r)
	}
	for _, by := range ActivitySorts {
		sortActivity(all, by)
		want := by
		if by == "name" {
			want = "daemons" // the first in the alphabet
		}
		if all[0].Name != want {
			t.Errorf("sorted by %s, %s is first", by, all[0].Name)
		}
	}
}

// TestActivityLockouts: a locked-out source has a row even when nothing else
// is remembered of it, and its refused connections are counted against it.
func TestActivityLockouts(t *testing.T) {
	for _, mode := range []BanMode{BanEnforce, BanObserve} {
		t.Run(string(mode), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := activityServer(t, lockoutLimits(mode))
				feed(s.limits, authFail("203.0.113.1"), 30)
				one := func() ActivityRow {
					t.Helper()
					rep, err := s.Activity(ActivityQuery{Sort: "locked"})
					if err != nil {
						t.Fatal(err)
					}
					if len(rep.Rows) != 1 || rep.Rows[0].Name != "203.0.113.1" || rep.Rows[0].Addresses != 1 {
						t.Fatalf("rows %+v, want 203.0.113.1 alone", rep.Rows)
					}
					r := rep.Rows[0]
					if r.LockedOut != rep.Total.LockedOut || r.WouldLockOut != rep.Total.WouldLockOut {
						t.Errorf("total %+v does not agree with the row", rep.Total)
					}
					return r
				}
				r := one()
				if mode == BanObserve {
					if r.LockedOut != 0 || r.WouldLockOut != 1 || r.LockedOutUntil != nil {
						t.Errorf("observed: %+v", r)
					}
					return
				}
				if r.LockedOut != 1 || r.WouldLockOut != 0 || r.LockedOutUntil == nil || !r.LockedOutUntil.After(time.Now()) {
					t.Errorf("enforced: %+v", r)
				}
				if admitted(s.limits, "203.0.113.1") {
					t.Fatal("a locked-out source was admitted")
				}
				if r := one(); r.Refusals != 1 || r.RefusalReason != scopeLockedOut {
					t.Errorf("after a refused connection: %+v", r)
				}
			})
		})
	}
}

// TestActivityEndToEnd: a broker's daemons, requests, relays and their bytes
// reach the report, and a ccbid can be looked up.
func TestActivityEndToEnd(t *testing.T) {
	s, addr := serveStats(t, Config{})
	// Sends back what it is sent, until the requester closes.
	lis := ccb.NewListener(ccb.ListenerConfig{
		BrokerAddr: addr, Security: plaintextSec(), Name: "echo", HeartbeatInterval: 30 * time.Second,
		Handler: func(conn net.Conn, _ ccb.InboundMeta) {
			defer conn.Close()
			_, _ = io.Copy(conn, conn)
		},
	})
	lctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() { _ = lis.Run(lctx) }()
	waitFor(t, "the registration", func() bool { return lis.Contact() != "" })
	contact := lis.Contact()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	row := func() ActivityRow {
		t.Helper()
		rep, err := s.Activity(ActivityQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Rows) != 1 || rep.Rows[0].Name != "127.0.0.1" {
			t.Fatalf("rows %+v, want 127.0.0.1 alone", rep.Rows)
		}
		return rep.Rows[0]
	}
	waitFor(t, "the daemon", func() bool {
		rep, err := s.Activity(ActivityQuery{})
		return err == nil && rep.Total.Daemons == 1
	})
	conn, err := ccb.Dial(ctx, contactsFor(t, contact), ccb.DialOptions{
		Security: plaintextSec(), ProxyReturnAddr: "<10.9.8.7:0?ccbid=" + contact + ">", RequireStreaming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	const n = 100_000
	go func() { _, _ = conn.Write(make([]byte, n)) }()
	if _, err := io.ReadFull(conn, make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the relay and its bytes", func() bool {
		r := row()
		return r.Relays == 1 && r.Requests == 1 && r.Registrations == 1 && r.Up > 0 && r.Down > 0
	})
	_ = conn.Close()
	waitFor(t, "the relay's end", func() bool { return row().Relays == 0 })

	rep, err := s.Activity(ActivityQuery{CCBID: contact})
	if err != nil {
		t.Fatal(err)
	}
	if r := rep.Registration; r == nil || !r.Connected || !r.Known || !strings.HasPrefix(r.Address, "127.0.0.1:") ||
		r.Since == nil || r.LastHeard == nil {
		t.Errorf("a connected ccbid: %+v", r)
	}
	stop()
	waitFor(t, "the drop", func() bool { r := row(); return r.Daemons == 0 && r.Drops == 1 && r.DropReason != "" })
	if rep, err = s.Activity(ActivityQuery{CCBID: fmt.Sprint(rep.Registration.CCBID)}); err != nil {
		t.Fatal(err)
	}
	if r := rep.Registration; r.Connected || !r.Known || r.Address != "127.0.0.1" || r.Since == nil {
		t.Errorf("a disconnected ccbid: %+v", r)
	}
	if rep, err = s.Activity(ActivityQuery{CCBID: "999999"}); err != nil || rep.Registration.Known {
		t.Errorf("an unknown ccbid: %+v, %v", rep.Registration, err)
	}
}
