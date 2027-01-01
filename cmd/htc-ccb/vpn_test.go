package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
)

func testLogger(t *testing.T) *logging.Logger {
	t.Helper()
	log, err := logging.New(&logging.Config{OutputPath: filepath.Join(t.TempDir(), "log")})
	if err != nil {
		t.Fatal(err)
	}
	return log
}

func vpnTestServer(t *testing.T) *ccbserver.Server {
	t.Helper()
	srv, err := ccbserver.New(ccbserver.Config{PublicAddress: "127.0.0.1:1",
		Security: &security.SecurityConfig{Authentication: security.SecurityNever}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func hasVPNStats(srv *ccbserver.Server) bool {
	ad := classad.New()
	srv.PublishStats(ad)
	_, ok := ad.EvaluateAttrInt("CCBVPNSessions")
	return ok
}

// Without CCB_VPN_SOCKET nothing is created, read or published, whatever the
// other knobs say.
func TestVPNOff(t *testing.T) {
	for _, knobs := range []string{"", "CCB_VPN_SOCKET =", "CCB_VPN_DNS = nonsense\nCCB_VPN_USERS = *"} {
		cfg := proxyConfig(t, knobs)
		v := bindVPNEarly(cfg, false, "")
		if v.ln != nil || v.path != "" || v.err != nil {
			t.Errorf("%q: %+v", knobs, v)
		}
		if err := v.configure(cfg, testLogger(t)); err != nil {
			t.Errorf("%q: %v", knobs, err)
		}
		srv := vpnTestServer(t)
		wait, err := v.start(t.Context(), srv, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		wait()
		if hasVPNStats(srv) {
			t.Errorf("%q: VPN statistics are published", knobs)
		}
	}
	// Nor do the modes that run beside a live broker take its socket.
	path := filepath.Join(shortDir(t), "s")
	cfg := proxyConfig(t, "CCB_VPN_SOCKET = "+path)
	for _, v := range []*vpnSocket{bindVPNEarly(cfg, true, ""), bindVPNEarly(cfg, false, "broker")} {
		if v.ln != nil || v.path != "" {
			t.Error("a check or a login bound the socket")
		}
	}
}

func TestVPNSocket(t *testing.T) {
	path := filepath.Join(shortDir(t), "htc-ccb", "vpn.sock")
	cfg := proxyConfig(t, "CCB_VPN_SOCKET = "+path)
	v := bindVPNEarly(cfg, false, "")
	if v.err != nil {
		t.Fatal(v.err)
	}
	defer v.close()
	for p, want := range map[string]os.FileMode{path: 0o666 | os.ModeSocket, filepath.Dir(path): 0o755 | os.ModeDir} {
		if st, err := os.Stat(p); err != nil || st.Mode() != want {
			t.Errorf("%s: mode %v, %v; want %v", p, st.Mode(), err, want)
		}
	}
	if err := v.configure(cfg, testLogger(t)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := vpnTestServer(t)
	wait, err := v.start(ctx, srv, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if !hasVPNStats(srv) {
		t.Error("VPN statistics are not published")
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("nonsense\n"))
	if got, _ := io.ReadAll(c); !strings.Contains(string(got), "not readable") {
		t.Errorf("answered %q", got)
	}
	_ = c.Close()
	cancel()
	wait()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the socket is still there: %v", err)
	}
}

// A socket that cannot be created costs jobs their network, not the pool its
// broker.
func TestVPNSocketUnavailable(t *testing.T) {
	for _, path := range []string{"relative/vpn.sock", "/nonexistent/dir/vpn.sock"} {
		cfg := proxyConfig(t, "CCB_VPN_SOCKET = "+path)
		v := bindVPNEarly(cfg, false, "")
		if v.err == nil || v.ln != nil {
			t.Errorf("%s: bound", path)
		}
		if err := v.configure(cfg, testLogger(t)); err != nil {
			t.Errorf("%s: %v", path, err)
		}
		if wait, err := v.start(t.Context(), nil, nil); err != nil {
			t.Error(err)
		} else {
			wait()
		}
	}
}

func TestVPNKnobs(t *testing.T) {
	path := filepath.Join(shortDir(t), "s")
	for _, bad := range []string{"CCB_VPN_DNS = dns.example.org", "CCB_VPN_DNS = ::1", "CCB_VPN_DNS = ,",
		"CCB_VPN_USERS = no-such-user-here"} {
		cfg := proxyConfig(t, "CCB_VPN_SOCKET = "+path+"\n"+bad)
		v := bindVPNEarly(cfg, false, "")
		if v.err != nil {
			t.Fatal(v.err)
		}
		if v.configure(cfg, testLogger(t)) == nil {
			t.Errorf("%s is accepted", bad)
		}
		v.close()
	}
	got, err := parseResolvers("8.8.8.8, 10.0.0.1:5353")
	if err != nil || fmt.Sprint(got) != "[8.8.8.8:53 10.0.0.1:5353]" {
		t.Errorf("parseResolvers = %v, %v", got, err)
	}

	me := uint32(os.Geteuid())
	for _, tc := range []struct {
		list    string
		allowed []uint32
		refused []uint32
	}{
		{"", []uint32{0, me}, []uint32{me + 1, 65534}},
		{"root, 1234", []uint32{0, 1234}, []uint32{1235}},
		{"1234", []uint32{1234}, []uint32{0, me}},
		{"*", []uint32{0, 1, 65534}, nil},
	} {
		allow, err := parseVPNUsers(tc.list)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range tc.allowed {
			if !allow(u) {
				t.Errorf("CCB_VPN_USERS = %q refuses %d", tc.list, u)
			}
		}
		for _, u := range tc.refused {
			if allow(u) {
				t.Errorf("CCB_VPN_USERS = %q allows %d", tc.list, u)
			}
		}
	}
}

func TestVPNExitKnobs(t *testing.T) {
	for _, tc := range []struct {
		knobs string
		proxy bool
		exit  bool
		allow string
		deny  string
		ports string
		fails bool
	}{
		{"CCB_VPN_TARGET_ALLOWLIST = nonsense\nCCB_VPN_BLOCKED_PORTS = nonsense", true, false, "[]", "[]", "[]", false},
		{"CCB_VPN_EXIT = true", true, true, "[]", "[]", "[25]", false},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_ALLOWLIST = 10.1.0.0/16, 8.8.8.8", true, true, "[10.1.0.0/16 8.8.8.8/32]", "[]", "[25]", false},
		{"CCB_VPN_EXIT = true", false, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_ALLOWLIST = *.example.org", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_ALLOWLIST =", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_ALLOWLIST = $(NOT_SET)", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_ALLOWLIST = 2001:db8::/32 8.8.8.8", true, true, "[2001:db8::/32 8.8.8.8/32]", "[]", "[25]", false},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_DENYLIST = 192.0.2.0/24, 2001:db8::1", true, true, "[]", "[192.0.2.0/24 2001:db8::1/128]", "[25]", false},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_DENYLIST =", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_DENYLIST = $(NOT_SET)", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_DENYLIST = ,", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_DENYLIST = 192.0.2.1 ccb.example.org", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_TARGET_ALLOWLIST = ,", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_BLOCKED_PORTS =", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_BLOCKED_PORTS = 25, 465 587", true, true, "[]", "[]", "[25 465 587]", false},
		{"CCB_VPN_EXIT = true\nCCB_VPN_BLOCKED_PORTS = None", true, true, "[]", "[]", "[]", false},
		{"CCB_VPN_EXIT = true\nCCB_VPN_BLOCKED_PORTS = ,", true, false, "[]", "[]", "[]", true},
		{"CCB_VPN_EXIT = true\nCCB_VPN_BLOCKED_PORTS = smtp", true, false, "[]", "[]", "[]", true},
	} {
		x, err := configureVPNExit(proxyConfig(t, tc.knobs), tc.proxy, false, testLogger(t))
		if x.on != tc.exit || fmt.Sprint(x.allow) != tc.allow || fmt.Sprint(x.deny) != tc.deny || fmt.Sprint(x.blocked) != tc.ports || (err != nil) != tc.fails {
			t.Errorf("%q: %+v %v", tc.knobs, x, err)
		}
		if x.on && x.blocked == nil {
			t.Errorf("%q: the ports are left to the server's default", tc.knobs)
		}
	}
}

func TestVPNSenders(t *testing.T) {
	for _, tc := range []struct {
		knobs    string
		may, not string // of these identities
		fails    bool
	}{
		{"ALLOW_DAEMON = *\nALLOW_ADMINISTRATOR = *\nALLOW_DEFAULT = *", "", "h-1@pool.example.org condor@pool.example.org unauthenticated@unmapped", false},
		{"CCB_VPN_ALLOW =", "", "h-1@pool.example.org", false},
		{"CCB_VPN_ALLOW = h-*@pool.example.org, spark@other.example.org\nDENY_ADMINISTRATOR = *\nDENY_DEFAULT = *",
			"h-1@pool.example.org spark@other.example.org", "condor@pool.example.org h-1@other.example.org unauthenticated@unmapped", false},
		{"CCB_VPN_ALLOW = *@pool.example.org\nCCB_VPN_DENY = h-9@*", "h-1@pool.example.org", "h-9@pool.example.org", false},
		{"CCB_VPN_ALLOW = *\nCCB_VPN_DENY = h-9@*", "h-1@pool.example.org", "h-9@pool.example.org", false},
		{"CCB_VPN_ALLOW = *\nCCB_VPN_DENY = $(NOT_SET)", "", "", true},
	} {
		var s vpnSenders
		if err := s.load(proxyConfig(t, tc.knobs)); (err != nil) != tc.fails {
			t.Errorf("%q: %v", tc.knobs, err)
		}
		for want, users := range map[bool]string{true: tc.may, false: tc.not} {
			for _, u := range strings.Fields(users) {
				if s.authorize("198.51.100.1:1234", u) != want {
					t.Errorf("%q: %s may send jobs' traffic: %v, want %v", tc.knobs, u, !want, want)
				}
			}
		}
	}
}

func TestVPNSendersReconfig(t *testing.T) {
	var s vpnSenders
	reconfig := s.reconfig(testLogger(t))
	for _, tc := range []struct {
		knobs string
		may   bool
	}{
		{"CCB_VPN_ALLOW = a@pool", true},
		{"CCB_VPN_ALLOW = b@pool\nCCB_VPN_DENY =", true}, // the last good lists stay
		{"CCB_VPN_ALLOW = b@pool", false},
	} {
		reconfig(proxyConfig(t, tc.knobs))
		if got := s.authorize("198.51.100.1:1234", "a@pool"); got != tc.may {
			t.Errorf("after a reconfig to %q: %v, want %v", tc.knobs, got, tc.may)
		}
	}
}
