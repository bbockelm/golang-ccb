package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/jobproxy"
)

func TestJobProxyAccounts(t *testing.T) {
	for _, tc := range []struct {
		knobs     string
		may, not  string
		described bool
		fails     bool
	}{
		{"", "", "nobody slot1 root", false, false},
		{"SLOT1_USER = slot1\nslot2_user = slot2\nSLOT3_USER = root", "slot1 slot2", "slot3 root nobody", true, false},
		{"DEDICATED_EXECUTE_ACCOUNT_REGEXP = slot[0-9]+", "slot1 slot22", "xslot1 slot1x root", true, false},
		{"DEDICATED_EXECUTE_ACCOUNT_REGEXP = slot[0-9+", "", "", false, true},
		{"SLOT1_USER = slot1\nCCB_JOB_PROXY_USERS = alice, bob", "alice bob", "slot1 root", true, false},
		{"CCB_JOB_PROXY_USERS = *", "alice slot1 nobody", "root", true, false},
		{"CCB_JOB_PROXY_USERS = root", "", "root", true, false},
	} {
		may, who, err := jobProxyAccounts(proxyConfig(t, tc.knobs))
		if (err != nil) != tc.fails {
			t.Errorf("%q: %v", tc.knobs, err)
			continue
		}
		if err != nil {
			continue
		}
		if (who != "") != tc.described {
			t.Errorf("%q: described as %q", tc.knobs, who)
		}
		for want, users := range map[bool]string{true: tc.may, false: tc.not} {
			for _, u := range strings.Fields(users) {
				if may(u) != want {
					t.Errorf("%q: %s may register: %v, want %v", tc.knobs, u, !want, want)
				}
			}
		}
	}
}

func TestJobProxyExitKnobs(t *testing.T) {
	const on = "CCB_JOB_PROXY_EXIT = true\n"
	for _, tc := range []struct {
		knobs   string
		on      bool
		targets int
		perPipe int
		fails   bool
		wild    bool
	}{
		{"", false, 0, 0, false, false},
		// On, with no list: every destination but the classes always refused.
		{on, true, 0, 1024, false, false},
		{on + "CCB_JOB_PROXY_TARGET_ALLOWLIST = example.org:443, *.example.net:*", true, 2, 1024, false, false},
		{on + "CCB_JOB_PROXY_TARGET_ALLOWLIST = example.org:443\nCCB_JOB_PROXY_MAX_STREAMS_PER_PIPE = 7", true, 1, 7, false, false},
		{on + "CCB_JOB_PROXY_TARGET_ALLOWLIST = *.example.net:*\nCCB_JOB_PROXY_WILDCARD_PRIVATE = true", true, 1, 1024, false, true},
		{on + "CCB_JOB_PROXY_TARGET_ALLOWLIST = example.org", false, 0, 0, true, false},
		// A list does not turn the exit on.
		{"CCB_JOB_PROXY_TARGET_ALLOWLIST = example.org:443", false, 0, 0, true, false},
		{"CCB_JOB_PROXY_EXIT = false", false, 0, 0, false, false},
		// Set, a list that names nothing does not mean every destination.
		{on + "CCB_JOB_PROXY_TARGET_ALLOWLIST = ,", false, 0, 0, true, false},
		{on + "CCB_JOB_PROXY_TARGET_ALLOWLIST = $(EMPTY), $(EMPTY)", false, 0, 0, true, false},
		{on + "CCB_JOB_PROXY_TARGET_ALLOWLIST = , example.org:443", true, 1, 1024, false, false},
		// Blank is unset.
		{on + "CCB_JOB_PROXY_TARGET_ALLOWLIST =", true, 0, 1024, false, false},
	} {
		x, err := configureJobProxyExit(proxyConfig(t, tc.knobs))
		if x.on != tc.on || len(x.targets) != tc.targets || x.perPipe != tc.perPipe || x.wildcardPrivate != tc.wild || (err != nil) != tc.fails {
			t.Errorf("%q: %+v %v", tc.knobs, x, err)
		}
	}
	// Knobs of the exit set with the exit off are reported, to be logged.
	for knobs, want := range map[string]string{
		"": "[]",
		"CCB_JOB_PROXY_WILDCARD_PRIVATE = true\nCCB_JOB_PROXY_MAX_STREAMS_PER_PIPE = 7":      "[CCB_JOB_PROXY_WILDCARD_PRIVATE CCB_JOB_PROXY_MAX_STREAMS_PER_PIPE]",
		"CCB_JOB_PROXY_EXIT = false\nCCB_JOB_PROXY_MAX_STREAMS_PER_PIPE = 7":                 "[CCB_JOB_PROXY_MAX_STREAMS_PER_PIPE]",
		on + "CCB_JOB_PROXY_WILDCARD_PRIVATE = true\nCCB_JOB_PROXY_MAX_STREAMS_PER_PIPE = 7": "[]",
	} {
		if x, err := configureJobProxyExit(proxyConfig(t, knobs)); err != nil || fmt.Sprint(x.ignored) != want {
			t.Errorf("%q: ignored %v, want %s (%v)", knobs, x.ignored, want, err)
		}
	}
	// The job proxy's exit reads the deny-list and blocked ports without
	// CCB_VPN_EXIT, and needs CCB_OUTBOUND_PROXY.
	x, err := configureVPNExit(proxyConfig(t, "CCB_VPN_BLOCKED_PORTS = 25, 587"), true, true, testLogger(t))
	if err != nil || x.on || fmt.Sprint(x.blocked) != "[25 587]" {
		t.Errorf("a job proxy exit: %+v %v", x, err)
	}
	if _, err := configureVPNExit(proxyConfig(t, ""), false, true, testLogger(t)); err == nil ||
		!strings.Contains(err.Error(), "CCB_JOB_PROXY_EXIT needs CCB_OUTBOUND_PROXY") {
		t.Errorf("a job proxy exit with no outbound proxy: %v", err)
	}
}

func TestJobProxyKnobs(t *testing.T) {
	// The proxy's port is held from here on, never closed and bound again.
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	sock := &jobProxySocket{ln: ln}
	local := localDir(t)
	jc, err := configureJobProxy(proxyConfig(t, strings.Join([]string{
		"LOCAL_DIR = " + local,
		"SLOT1_USER = slot1",
		"CCB_JOB_PROXY_HANDSHAKE_TIMEOUT = 7",
		"CCB_JOB_PROXY_MAX_STREAMS_PER_JOB = 3",
		"CCB_JOB_PROXY_MAX_STREAMS = 30",
		"CCB_JOB_PROXY_MAX_REGISTRATIONS_PER_ACCOUNT = 5",
		"CCB_JOB_PROXY_MAX_REGISTRATIONS = 50",
		"CCB_JOB_PROXY_BANDWIDTH_PER_JOB = 1M",
		"CCB_JOB_PROXY_BANDWIDTH_TOTAL = 10M",
		"CCB_JOB_PROXY_AUTH_FAILURE_RATE = 2",
		"CCB_JOB_PROXY_AUTH_FAILURE_BURST = 4",
		"CCB_JOB_PROXY_NEXT_HOP = wss://exit.example.org/ccb",
		"CCB_JOB_PROXY_TUNNEL_IDLE_TIMEOUT = 9",
		"CCB_JOB_PROXY_IDLE_TIMEOUT = 11",
		"CCB_JOB_PROXY_REQUIRE_CONFINEMENT = false",
	}, "\n")), sock, testLogger(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if jc.HandshakeTimeout != 7*time.Second || jc.MaxStreamsPerJob != 3 || jc.MaxStreams != 30 ||
		jc.MaxRegistrationsPerAccount != 5 || jc.MaxRegistrations != 50 ||
		jc.BandwidthPerJob.PerSecond != 1<<20 || jc.BandwidthTotal.PerSecond != 10<<20 ||
		jc.AuthFailures.PerSecond != 2 || jc.AuthFailures.Burst != 4 ||
		jc.NextHop != "wss://exit.example.org/ccb" || jc.TunnelIdleTimeout != 9*time.Second ||
		jc.Listener != ln || jc.Spawn == nil || !jc.MayRegister("slot1") || jc.MayRegister("root") {
		t.Errorf("job proxy config = %+v", jc)
	}
	// The FS directory defaults under LOCAL_DIR, made like /tmp.
	if fi, err := os.Stat(jc.FSDir); jc.FSDir != filepath.Join(local, "job_proxy_fs") || err != nil ||
		fi.Mode()&(os.ModeSticky|0o777) != os.ModeSticky|0o777 {
		t.Errorf("FS directory %q: %v %v", jc.FSDir, fi, err)
	}
	if off, err := configureJobProxy(proxyConfig(t, ""), &jobProxySocket{}, testLogger(t), nil); off != nil || err != nil {
		t.Errorf("with no port: %+v %v", off, err)
	}
	for _, bad := range []string{"CCB_JOB_PROXY_BANDWIDTH_PER_JOB = fast", "CCB_JOB_PROXY_AUTH_FAILURE_RATE = -1", "CCB_JOB_PROXY_USER = root"} {
		if _, err := configureJobProxy(proxyConfig(t, bad), sock, testLogger(t), nil); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

func TestJobProxyChildIdentity(t *testing.T) {
	uid, gid, err := jobProxyChildIdentity(proxyConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case os.Geteuid() == 0 && (uid <= 0 || gid < 0):
		t.Errorf("as root the child runs as %d:%d", uid, gid)
	case os.Geteuid() != 0 && uid != -1 && uid != os.Geteuid():
		t.Errorf("the child runs as %d, not the broker's user %d", uid, os.Geteuid())
	}
}

// TestMain runs the test binary as the job proxy's child when the broker
// under test starts one, as htc-ccb itself does.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == jobProxyChildCommand {
		if err := runJobProxyChild(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// refuseAll is a broker that knows no secret.
type refuseAll struct{}

func (refuseAll) Check([]byte) jobproxy.Code { return jobproxy.CodeBadCredential }
func (refuseAll) Owner([]byte) (int, bool)   { return 0, false }
func (refuseAll) Connect(context.Context, jobproxy.Request) (jobproxy.Pending, jobproxy.Code) {
	return nil, jobproxy.CodeBadCredential
}

// The child htc-ccb starts is this binary in child mode, with the flags
// configureJobProxy gives it.
func TestJobProxyChildMode(t *testing.T) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	jc, err := configureJobProxy(proxyConfig(t, "LOCAL_DIR = "+localDir(t)+"\nCCB_JOB_PROXY_REQUIRE_CONFINEMENT = false\nCCB_JOB_PROXY_IDLE_TIMEOUT = 1"),
		&jobProxySocket{ln: ln}, testLogger(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	sup, err := jobproxy.NewSupervisor(jobproxy.SupervisorConfig{Listener: ln, Handler: refuseAll{}, Spawn: jc.Spawn})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- sup.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	c, err := net.DialTimeout("tcp", ln.Addr().String(), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	// SOCKS5: offer username/password, then send a secret the broker does
	// not know.
	secret := strings.Repeat("0", 64)
	msg := append([]byte{5, 1, 2, 1, 3}, "job"...)
	msg = append(append(msg, byte(len(secret))), secret...)
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("reading the child's answer: %v", err)
	}
	if reply[0] != 5 || reply[1] != 2 || reply[2] != 1 || reply[3] == 0 {
		t.Errorf("the child answered %v, want method 2 and a failed authentication", reply)
	}
	if sup.Spawned() != 1 {
		t.Errorf("%d children started, want 1", sup.Spawned())
	}
}

// localDir is a new directory only its owner may write, whatever the
// umask: t.TempDir's are made with it.
func localDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // as a LOCAL_DIR is
		t.Fatal(err)
	}
	return dir
}
