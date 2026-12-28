package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/htcondor/golang-htcondor/config"
)

// shortDir is a directory whose path leaves room for a Unix socket's name;
// t.TempDir's does not on macOS.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ccbtop")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func topConfig(t *testing.T, text string) *config.Config {
	t.Helper()
	cfg, err := config.NewFromReader(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestTopSocketPath(t *testing.T) {
	for _, tc := range []struct{ conf, want string }{
		{"LOG = /var/log/condor\n", "/var/log/condor/htc-ccb.top"},
		{"LOG = /var/log/condor\nCCB_TOP_SOCKET = /run/ccb/top\n", "/run/ccb/top"},
		{"LOG = /var/log/condor\nCCB_TOP_SOCKET = None\n", ""},
	} {
		if got := topSocketPath(topConfig(t, tc.conf)); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.conf, got, tc.want)
		}
	}
}

// TestTopSocket: the socket is its owner's alone, answers queries, reports a
// refused one, and is gone once the broker stops.
func TestTopSocket(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, topSocketName)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var asked ccbserver.ActivityQuery
	reports := 0
	since := time.Date(2026, 12, 27, 9, 0, 0, 0, time.FixedZone("CST", -6*3600))
	wait := startTop(ctx, topConfig(t, "LOG = "+dir+"\n"), slog.New(slog.DiscardHandler), topSource{
		report: func(q ccbserver.ActivityQuery) (ccbserver.ActivityReport, error) {
			reports++
			if q.By == "planet" {
				return ccbserver.ActivityReport{}, errors.New("cannot group by planet")
			}
			asked = q
			return ccbserver.ActivityReport{PublicAddress: "b:1"}, nil
		},
		upstreams: func() []ccbserver.UpstreamStatus {
			return []ccbserver.UpstreamStatus{
				{NextHop: "a:9618", State: ccbserver.UpstreamConnected, Contact: "a:9618#3", ConnectedSince: since, Reconnects: 2},
				{NextHop: "https://user:secret@b.example/ccb?token=x", State: ccbserver.UpstreamConnecting},
			}
		},
	})
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want a socket with 0600", st.Mode())
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("%d names in the directory, want the socket alone", len(left))
	}
	q := topQuery{ActivityQuery: ccbserver.ActivityQuery{By: ccbserver.ByASN, Sort: "up", Limit: 3}}
	answer, err := askTop(ctx, path, q)
	if err != nil || answer.Report.PublicAddress != "b:1" || asked != q.ActivityQuery || len(answer.Upstreams) != 2 {
		t.Errorf("reply %+v, %v; asked %+v", answer, err, asked)
	}
	if _, err := askTop(ctx, path, topQuery{ActivityQuery: ccbserver.ActivityQuery{By: "planet"}}); err == nil || !strings.Contains(err.Error(), "planet") {
		t.Errorf("a refused query: %v", err)
	}

	// The exchange as another program sees it: the upstreams alone, without
	// a report being built; and a query of before the upstreams, answered
	// as it was, with them beside the report.
	before := reports
	want := `{"upstreams":[{"next_hop":"a:9618","state":"Connected","contact":"a:9618#3","connected_since":"2026-12-27T15:00:00Z","reconnects":2},` +
		`{"next_hop":"https://b.example","state":"Connecting","reconnects":0}]}`
	if got := rawTop(t, path, `{"upstreams_only": true}`); got != want {
		t.Errorf("upstreams only:\n%s\nwant\n%s", got, want)
	}
	if reports != before {
		t.Error("an upstreams-only query built a report")
	}
	var full map[string]json.RawMessage
	if err := json.Unmarshal([]byte(rawTop(t, path, `{"by":"asn","sort":"up","limit":3}`)), &full); err != nil {
		t.Fatal(err)
	}
	if asked != q.ActivityQuery || full["report"] == nil || full["upstreams"] == nil || full["error"] != nil {
		t.Errorf("a query without upstreams_only: %v; asked %+v", full, asked)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("GET / HTTP/1.0\r\n"))
	var reply topReply
	if err := json.NewDecoder(c).Decode(&reply); err != nil || reply.Error == "" {
		t.Errorf("a query that is not JSON: %+v, %v", reply, err)
	}
	_ = c.Close()

	cancel()
	wait()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket is still there after the broker stopped: %v", err)
	}
	if _, err := askTop(context.Background(), path, q); err == nil || !strings.Contains(err.Error(), "no broker is running here") {
		t.Errorf("asking a stopped broker: %v", err)
	}
}

// rawTop sends query on the socket at path and returns the reply's line.
func rawTop(t *testing.T, path, query string) string {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte(query)); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(b), "\n")
}

// TestTopSocketUpstreams: an inside CCB's socket says, for the upstreams-only
// query, which upstream is Connecting, Connected and Disconnected as each
// becomes so.
func TestTopSocketUpstreams(t *testing.T) {
	outLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	outside, err := ccbserver.New(ccbserver.Config{PublicAddress: outLn.Addr().String(), Security: plaintextTestSec()})
	if err != nil {
		t.Fatal(err)
	}
	tracked := &closingListener{Listener: outLn}
	outCtx, kill := context.WithCancel(context.Background())
	outDone := make(chan struct{})
	go func() { defer close(outDone); _ = outside.Serve(outCtx, tracked) }()
	stopOutside := func() { kill(); tracked.closeAll(); <-outDone }
	t.Cleanup(func() { kill(); tracked.closeAll() })

	// Nothing answers here, so it never registers.
	nobody, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	never := nobody.Addr().String()
	_ = nobody.Close()

	inLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	inside, err := ccbserver.New(ccbserver.Config{
		PublicAddress: inLn.Addr().String(),
		Security:      plaintextTestSec(),
		Upstream: &ccbserver.UpstreamConfig{
			BrokerAddrs:       []string{outLn.Addr().String(), never},
			Security:          plaintextTestSec(),
			HeartbeatInterval: 30 * time.Second,
			ReconnectInterval: 200 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	serveTestBroker(t, inLn, inside)

	dir := shortDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait := startTop(ctx, topConfig(t, "LOG = "+dir+"\n"), slog.New(slog.DiscardHandler),
		topSource{report: inside.Activity, upstreams: inside.UpstreamStatus})
	defer func() { cancel(); wait() }()
	path := filepath.Join(dir, topSocketName)

	until := func(state string) []topUpstream {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			reply, err := askTop(ctx, path, topQuery{UpstreamsOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			if reply.Report != nil || len(reply.Upstreams) != 2 {
				t.Fatalf("upstreams only: %+v", reply)
			}
			if reply.Upstreams[0].State == state {
				return reply.Upstreams
			}
			if time.Now().After(deadline) {
				t.Fatalf("the upstream is %q, want %q", reply.Upstreams[0].State, state)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	ups := until(ccbserver.UpstreamConnected)
	if ups[0].NextHop != outLn.Addr().String() || ups[0].Contact == "" || ups[0].ConnectedSince.IsZero() {
		t.Errorf("the connected upstream: %+v", ups[0])
	}
	if ups[1].NextHop != never || ups[1].State != ccbserver.UpstreamConnecting || ups[1].Contact != "" {
		t.Errorf("the upstream nothing answers at: %+v", ups[1])
	}
	contact := ups[0].Contact

	// The full query, as before, and the upstreams with it.
	reply, err := askTop(ctx, path, topQuery{})
	if err != nil || reply.Report == nil || len(reply.Upstreams) != 2 {
		t.Fatalf("the full query: %+v, %v", reply, err)
	}
	var b bytes.Buffer
	if err := printTop(&b, reply, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "upstream: "+outLn.Addr().String()+" connected") {
		t.Errorf("htc-ccb top does not show the upstream:\n%s", b.String())
	}

	stopOutside()
	ups = until(ccbserver.UpstreamDisconnected)
	if ups[0].Contact != contact || !ups[0].ConnectedSince.IsZero() {
		t.Errorf("the dropped upstream: %+v", ups[0])
	}
}

// closingListener can close every connection it accepted, as a broker that
// dies does.
type closingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *closingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *closingListener) closeAll() {
	_ = l.Close()
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Close()
	}
}

// TestListenTopReplacesOnlyTheDead: a socket left by a broker that crashed is
// replaced; a live broker's, and a file that is no socket, are left alone.
func TestListenTopReplacesOnlyTheDead(t *testing.T) {
	path := filepath.Join(shortDir(t), "s")
	dead, err := listenTop(path)
	if err != nil {
		t.Fatal(err)
	}
	if l, err := listenTop(path); err == nil {
		_ = l.Close()
		t.Error("took a live broker's socket")
	}
	_ = dead.Close() // leaves the name behind, as a crash does
	if _, err := os.Lstat(path); err != nil {
		t.Fatal(err)
	}
	l, err := listenTop(path)
	if err != nil {
		t.Fatalf("a dead broker's socket was not replaced: %v", err)
	}
	_ = l.Close()

	file := filepath.Join(filepath.Dir(path), "f")
	if err := os.WriteFile(file, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenTop(file); err == nil {
		t.Error("replaced a file that is not a socket")
	}
	if b, _ := os.ReadFile(file); string(b) != "keep" {
		t.Error("the file was changed")
	}
}

func topReport() *ccbserver.ActivityReport {
	now := time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
	until := now.Add(12*time.Minute + 30*time.Second)
	return &ccbserver.ActivityReport{
		Time: now, UptimeSeconds: 93784, PublicAddress: "ccb.example:9618", MemoryBytes: 465 << 20, LockoutMode: "enforce",
		Total: ccbserver.ActivityRow{Daemons: 5700, Relays: 12, Registrations: 40, Drops: 3, Requests: 2400, Refusals: 7,
			Up: 12.5 * (1 << 20), Down: 2048, LockedOut: 1},
		By: ccbserver.ByAddress, Sort: "daemons", RowCount: 5,
		Rows: []ccbserver.ActivityRow{
			{Name: "192.0.2.1", Addresses: 1, Daemons: 5699, Relays: 12, Up: 12.5 * (1 << 20), Down: 2048, Registrations: 40,
				Drops: 3, Requests: 2400, DropReason: "connection reset"},
			{Name: "198.51.100.7", Addresses: 1, Daemons: 1, Refusals: 7, RefusalReason: "locked-out", LockedOut: 1, LockedOutUntil: &until},
		},
	}
}

func TestPrintTop(t *testing.T) {
	const want = `htc-ccb ccb.example:9618  up 1d2h  465 MiB  03:00:00 UTC
5700 daemons  12 relays  up 12 MiB/s  down 2.0 KiB/s
last minute: 40 registrations  3 drops  2400 requests (40.0/s)  7 refusals  |  1 locked out

ADDRESS       DAEMONS*  RELAYS    UP/S   DOWN/S  REG/M  DROP/M  REQ/M  REFUSED/M  LOCKED  WHY
192.0.2.1         5699      12  12 MiB  2.0 KiB     40       3   2400          0       -  drops: connection reset
198.51.100.7         1       0     0 B      0 B      0       0      0          7  12m30s  refusals: locked-out
... and 3 more
`
	var b bytes.Buffer
	if err := printTop(&b, &topReply{Report: topReport()}, false); err != nil {
		t.Fatal(err)
	}
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}

	now := topReport().Time
	ups := []topUpstream{
		{NextHop: "a.example:9618", State: ccbserver.UpstreamConnected, ConnectedSince: now.Add(-2 * time.Hour), Reconnects: 3},
		{NextHop: "b.example:9618", State: ccbserver.UpstreamDisconnected, Contact: "b.example:9618#4"},
	}
	const upLine = "upstream: a.example:9618 connected 2h0m (3 reconnects)  |  b.example:9618 disconnected"
	if got := summaryLines(topReport(), ups)[3]; got != upLine {
		t.Errorf("upstream line %q, want %q", got, upLine)
	}
	if n := len(summaryLines(topReport(), ups)) + len(tableLines(topReport())) - 2 + 1; n > topHeaderLines {
		t.Errorf("%d lines around the rows, with upstreams and a note; topHeaderLines is %d", n, topHeaderLines)
	}

	b.Reset()
	if err := printTop(&b, &topReply{Report: topReport(), Upstreams: ups}, true); err != nil {
		t.Fatal(err)
	}
	var back struct {
		ccbserver.ActivityReport
		Upstreams []topUpstream `json:"upstreams"`
	}
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back.Rows[0].Up != 12.5*(1<<20) || back.Total.Daemons != 5700 ||
		len(back.Upstreams) != 2 || back.Upstreams[1].State != ccbserver.UpstreamDisconnected {
		t.Errorf("JSON did not round-trip: %v\n%s", err, b.String())
	}
}

// TestPrintTopPeerText: what a peer chose cannot reach the terminal as
// escape sequences or extra lines.
func TestPrintTopPeerText(t *testing.T) {
	const evil = "x\x1b[2J\r\n\u009b31m\u202eevil\xff"
	rep := topReport()
	rep.Rows[0].DropReason = evil
	now := rep.Time
	for name, r := range map[string]*ccbserver.ActivityRegistration{
		"rows":         nil,
		"connected":    {CCBID: 7, Known: true, Connected: true, Name: evil, Address: "192.0.2.1:5", Since: &now, LastHeard: &now},
		"disconnected": {CCBID: 7, Known: true, Name: evil, Address: "192.0.2.1", Since: &now},
	} {
		rep.Registration = r
		var b bytes.Buffer
		if err := printTop(&b, &topReply{Report: rep, Upstreams: []topUpstream{{NextHop: evil, State: evil}}}, false); err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(b.String(), "\x1b\r\u009b\u202e") || !utf8.Valid(b.Bytes()) {
			t.Errorf("%s: %q", name, b.String())
		}
		if !strings.Contains(b.String(), "evil") {
			t.Errorf("%s: the name is missing: %q", name, b.String())
		}
	}
}

func TestTopKeys(t *testing.T) {
	q := ccbserver.ActivityQuery{By: ccbserver.ByAddress, Sort: "daemons"}
	for _, k := range []byte("bbsr?r") {
		if topKey(k, &q) {
			t.Fatalf("%q quit", k)
		}
	}
	if q.By != ccbserver.ByASN || q.Sort != "name" {
		t.Errorf("after bbsr?r: %+v, want asn by name", q)
	}
	topKey('b', &q)
	topKey('b', &q)
	topKey('s', &q)
	if q.By != ccbserver.ByAddress || q.Sort != "daemons" {
		t.Errorf("did not wrap around: %+v", q)
	}
	for _, k := range []byte{'q', 3, 4} {
		if !topKey(k, &q) {
			t.Errorf("%q did not quit", k)
		}
	}
}

func TestTopScreen(t *testing.T) {
	got := screen([]string{"héllo world", "b", "c"}, 6, 2)
	if want := "\x1b[Hhéllo…\x1b[K\r\nb\x1b[K\x1b[J"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestTopUnits(t *testing.T) {
	for b, want := range map[float64]string{
		0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 10 << 10: "10 KiB", 1023.9 * 1024: "1.0 MiB", 3 << 30: "3.0 GiB",
	} {
		if got := size(b); got != want {
			t.Errorf("size(%v) = %q, want %q", b, got, want)
		}
	}
	for d, want := range map[time.Duration]string{
		-time.Second: "0s", 59 * time.Second: "59s", 61 * time.Second: "1m1s", 3 * time.Hour: "3h0m", 50 * time.Hour: "2d2h",
	} {
		if got := span(d); got != want {
			t.Errorf("span(%v) = %q, want %q", d, got, want)
		}
	}
}
