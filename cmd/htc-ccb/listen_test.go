package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"
	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// sharedPortHost is a host with a condor_shared_port: its socket directory and
// the ad it writes. The directory is short: a Unix socket path is limited to
// about 100 bytes, which t.TempDir on macOS nearly uses up.
type sharedPortHost struct {
	lock, adFile, logFile string
}

func newSharedPortHost(t *testing.T) sharedPortHost {
	t.Helper()
	lock, err := os.MkdirTemp("", "sp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(lock) })
	h := sharedPortHost{lock: lock, adFile: filepath.Join(lock, "shared_port_ad"), logFile: filepath.Join(t.TempDir(), "log")}
	ad := "MyAddress = \"<192.0.2.7:9618?addrs=192.0.2.7-9618&alias=cm.example.org>\"\n"
	if err := os.WriteFile(h.adFile, []byte(ad), 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

// daemon starts a broker's daemon outside condor_master with knobs on top of
// the host's shared-port configuration.
func (h sharedPortHost) daemon(t *testing.T, knobs map[string]string) (*daemon.Daemon, *logging.Logger) {
	t.Helper()
	t.Setenv("CONDOR_INHERIT", "")
	cfg := config.NewEmpty()
	cfg.Set("LOCK", h.lock)
	cfg.Set("SHARED_PORT_DAEMON_AD_FILE", h.adFile)
	for k, v := range knobs {
		cfg.Set(k, v)
	}
	log, err := logging.New(&logging.Config{OutputPath: h.logFile})
	if err != nil {
		t.Fatal(err)
	}
	d, err := daemon.New(daemon.Options{Subsys: "CCB", Config: cfg, Logger: log, ShutdownGrace: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if d.UnderMaster() {
		t.Fatal("test daemon thinks it runs under condor_master")
	}
	return d, log
}

func (h sharedPortHost) logText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(h.logFile)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// open runs openCommandSocket and closes what it opened when the test ends.
func open(t *testing.T, d *daemon.Daemon, log *logging.Logger, listen string, explicit bool, sock, localName string) commandSocket {
	t.Helper()
	cs, err := openCommandSocket(d, listen, explicit, sock, localName, false, log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, ln := range cs.listeners() {
			_ = ln.Close()
		}
	})
	return cs
}

// sockets lists the socket directory.
func (h sharedPortHost) sockets(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(h.lock, "daemon_sock"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	return names
}

func sockOf(t *testing.T, addr string) string {
	t.Helper()
	info, err := addresses.ParseSinful(addr)
	if err != nil {
		t.Fatalf("parsing %q: %v", addr, err)
	}
	return info.SharedPortID
}

// TestCommandSocketSock: a broker with no master, on a host with a
// condor_shared_port, registers there under exactly the -sock id, as
// DaemonCore does, advertises the shared port's address with that id, and
// binds no TCP port when -listen is not given.
func TestCommandSocketSock(t *testing.T) {
	h := newSharedPortHost(t)
	d, log := h.daemon(t, nil)
	cs := open(t, d, log, "127.0.0.1:0", false, "ccb", "")
	if _, tcp := cs.ln.Addr().(*net.TCPAddr); tcp || cs.extra != nil {
		t.Fatalf("listeners %v, want only the shared-port endpoint", cs.listeners())
	}
	if cs.sharedPortID != "ccb" || !cs.renamed(d) {
		t.Errorf("shared-port id %q (renamed %v), want ccb", cs.sharedPortID, cs.renamed(d))
	}
	if got := h.sockets(t); len(got) != 1 || got[0] != "ccb" {
		t.Errorf("socket directory holds %v, want only ccb", got)
	}
	pub, err := advertisedAddress(d, cs, "", log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "192.0.2.7:9618?") || sockOf(t, pub) != "ccb" || !strings.Contains(pub, "alias=cm.example.org") {
		t.Errorf("advertised %q, want the shared port's address with sock=ccb", pub)
	}
	if strings.Contains(h.logText(t), "was generated") {
		t.Error("a -sock id was reported as generated")
	}
}

// TestCommandSocketGeneratedID: without -sock the id is generated as
// SharedPortEndpoint does, from -local-name if given, else the subsystem.
func TestCommandSocketGeneratedID(t *testing.T) {
	for _, tc := range []struct{ localName, base string }{{"", "ccb"}, {"West", "west"}} {
		t.Run(tc.base, func(t *testing.T) {
			h := newSharedPortHost(t)
			d, log := h.daemon(t, nil)
			cs := open(t, d, log, "127.0.0.1:0", false, "", tc.localName)
			want := regexp.MustCompile(fmt.Sprintf(`^%s_%d_[0-9a-f]{4}$`, tc.base, os.Getpid()))
			if !want.MatchString(cs.sharedPortID) {
				t.Errorf("shared-port id %q, want %s", cs.sharedPortID, want)
			}
			if got := h.sockets(t); len(got) != 1 || got[0] != cs.sharedPortID {
				t.Errorf("socket directory holds %v, want only %s", got, cs.sharedPortID)
			}
			if !strings.Contains(h.logText(t), "the shared-port id was generated") {
				t.Error("a generated id was not reported")
			}
		})
	}
}

// TestCommandSocketSockReplacesSocket: a socket already at the -sock name is
// removed and replaced, as SharedPortEndpoint does.
func TestCommandSocketSockReplacesSocket(t *testing.T) {
	h := newSharedPortHost(t)
	d, log := h.daemon(t, nil)
	first := open(t, d, log, "127.0.0.1:0", false, "ccb", "")
	d2, log2 := h.daemon(t, nil)
	second := open(t, d2, log2, "127.0.0.1:0", false, "ccb", "")
	if second.sharedPortID != "ccb" {
		t.Fatalf("second id %q", second.sharedPortID)
	}
	path := filepath.Join(h.lock, "daemon_sock", "ccb")
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatalf("dialing the replaced socket: %v", err)
	}
	_ = c.Close()
	_ = first
}

// TestCommandSocketBadSock: ids C++ cannot bind in the socket directory are
// refused.
func TestCommandSocketBadSock(t *testing.T) {
	h := newSharedPortHost(t)
	for _, id := range []string{".", "..", "a/b", "../x", "a b"} {
		d, log := h.daemon(t, nil)
		if cs, err := openCommandSocket(d, "127.0.0.1:0", false, id, "", false, log); err == nil {
			for _, ln := range cs.listeners() {
				_ = ln.Close()
			}
			t.Errorf("-sock %q accepted", id)
		}
	}
	if _, err := os.Stat(filepath.Join(h.lock, "daemon_sock")); err != nil && !os.IsNotExist(err) {
		t.Errorf("socket directory: %v", err)
	}
	if _, err := os.Stat(h.lock); err != nil {
		t.Errorf("lock directory removed: %v", err)
	}
}

// TestCommandSocketExplicitListen: an explicit -listen is bound beside the
// shared-port endpoint and served, but the contacts name the shared port;
// one line names both.
func TestCommandSocketExplicitListen(t *testing.T) {
	h := newSharedPortHost(t)
	d, log := h.daemon(t, nil)
	cs := open(t, d, log, "127.0.0.1:0", true, "ccb", "")
	if cs.sharedPortID != "ccb" || cs.extra == nil || len(cs.listeners()) != 2 {
		t.Fatalf("listeners %v (id %q), want the endpoint and the -listen port", cs.listeners(), cs.sharedPortID)
	}
	pub, err := advertisedAddress(d, cs, "", log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "192.0.2.7:9618?") || sockOf(t, pub) != "ccb" {
		t.Errorf("advertised %q, want the shared port's address with sock=ccb", pub)
	}
	line := regexp.MustCompile(`serving on the -listen port as well.*`).FindString(h.logText(t))
	if !strings.Contains(line, cs.extra.Addr().String()) || !strings.Contains(line, "sock=ccb") {
		t.Errorf("no line naming the advertised contact and the -listen port; got %q", line)
	}
}

// TestCommandSocketAlone: with shared port off, no shared-port server, or a
// socket directory it cannot write (SharedPortEndpoint::UseSharedPort), the
// broker binds -listen, and only that.
func TestCommandSocketAlone(t *testing.T) {
	for name, knobs := range map[string]map[string]string{
		"shared port off":       {"USE_SHARED_PORT": "false"},
		"CCB shared port off":   {"CCB_USE_SHARED_PORT": "false"},
		"no shared-port server": {"SHARED_PORT_DAEMON_AD_FILE": "/nonexistent/shared_port_ad"},
		"unwritable socket dir": nil,
	} {
		t.Run(name, func(t *testing.T) {
			h := newSharedPortHost(t)
			if knobs == nil {
				if os.Geteuid() == 0 {
					t.Skip("root writes any directory")
				}
				dir := filepath.Join(h.lock, "daemon_sock")
				if err := os.Mkdir(dir, 0o500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			}
			d, log := h.daemon(t, knobs)
			cs := open(t, d, log, "127.0.0.1:0", true, "ccb", "")
			if _, tcp := cs.ln.Addr().(*net.TCPAddr); !tcp || cs.sharedPortID != "" || cs.extra != nil {
				t.Fatalf("listeners %v (id %q), want the -listen TCP port alone", cs.listeners(), cs.sharedPortID)
			}
			if !strings.Contains(h.logText(t), "-sock is not used") {
				t.Error("the unused -sock was not reported")
			}
		})
	}
}

// TestAdvertisedTCPAddress: a wildcard bind is advertised with a dialable
// host in place of the wildcard (here TCP_FORWARDING_HOST, first on C++'s
// ladder).
func TestAdvertisedTCPAddress(t *testing.T) {
	h := newSharedPortHost(t)
	d, log := h.daemon(t, map[string]string{"USE_SHARED_PORT": "false", "TCP_FORWARDING_HOST": "ccb.example.org"})
	cs := open(t, d, log, "0.0.0.0:0", false, "", "")
	pub, err := advertisedAddress(d, cs, "", log)
	if err != nil {
		t.Fatal(err)
	}
	port := cs.ln.Addr().(*net.TCPAddr).Port
	if !strings.HasPrefix(pub, fmt.Sprintf("ccb.example.org:%d", port)) {
		t.Errorf("advertised %q, want ccb.example.org:%d", pub, port)
	}
}

// TestPublicNamesAnotherSock: behind the shared port, a -public naming no id
// or another one is warned about, unless it is a plain address of the -listen
// port served beside the endpoint; it is still what is advertised.
func TestPublicNamesAnotherSock(t *testing.T) {
	h := newSharedPortHost(t)
	const warning = "-public does not name this broker's shared-port id"
	d, log := h.daemon(t, nil)
	alone := open(t, d, log, "", false, "ccb", "")
	d2, log2 := h.daemon(t, nil)
	listen := open(t, d2, log2, "127.0.0.1:0", true, "ccb2", "")
	listenPort := listen.extra.Addr().(*net.TCPAddr).Port
	for _, tc := range []struct {
		cs     commandSocket
		d      *daemon.Daemon
		log    *logging.Logger
		public string
		warn   bool
	}{
		{alone, d, log, "ccb.example.org:9618?sock=ccb", false},
		{alone, d, log, "ccb.example.org:9618?sock=ccb_123_abcd", true},
		{alone, d, log, "ccb.example.org:9618", true},
		{listen, d2, log2, "ccb.example.org:9618?sock=ccb2", false},
		{listen, d2, log2, fmt.Sprintf("ccb.example.org:%d", listenPort), false},
		{listen, d2, log2, "ccb.example.org:9618?sock=ccb", true},
		{listen, d2, log2, fmt.Sprintf("ccb.example.org:%d", listenPort+1), true},
	} {
		before := strings.Count(h.logText(t), warning)
		if pub, _ := advertisedAddress(tc.d, tc.cs, tc.public, tc.log); pub != tc.public {
			t.Errorf("advertised %q, want -public %q", pub, tc.public)
		}
		if warned := strings.Count(h.logText(t), warning) > before; warned != tc.warn {
			t.Errorf("-public %s (id %s): warned %v, want %v", tc.public, tc.cs.sharedPortID, warned, tc.warn)
		}
	}
}

// TestBindSharedPortID: every per-level policy checks FS channel binding
// against the id the endpoint was registered under, without changing the
// policy it was built from.
func TestBindSharedPortID(t *testing.T) {
	built := &security.SecurityConfig{SharedPortID: "ccb_1_abcd"}
	srv := cedarserver.New(&security.SecurityConfig{})
	srv.SecurityConfigForCommand = func(int) *security.SecurityConfig { return built }
	bindSharedPortID(srv, "ccb")
	if got := srv.SecurityConfigForCommand(67).SharedPortID; got != "ccb" {
		t.Errorf("SharedPortID %q, want ccb", got)
	}
	if built.SharedPortID != "ccb_1_abcd" {
		t.Errorf("the built policy was changed to %q", built.SharedPortID)
	}
}

func TestGeneratedSharedPortID(t *testing.T) {
	if id := generateEndpointName("CCB"); !regexp.MustCompile(fmt.Sprintf(`^ccb_%d_[0-9a-f]{4}$`, os.Getpid())).MatchString(id) {
		t.Errorf("generateEndpointName(CCB) = %q", id)
	}
	for id, want := range map[string]bool{
		"ccb_12345_a1b2":   true,
		"ccb_12345_a1b2_3": true,
		"ccb":              false,
		"ccb2":             false,
		"collector":        false,
		"ccb_west":         false,
	} {
		if got := generatedSharedPortID.MatchString(id); got != want {
			t.Errorf("generatedSharedPortID(%q) = %v, want %v", id, got, want)
		}
	}
}

// TestAdMyAddressNamesSock: after the endpoint is registered under -sock, the
// collector ad's MyAddress names that id, not the one golang-htcondor
// registered and the broker closed -- also when -public is a wildcard and so
// does not replace it.
func TestAdMyAddressNamesSock(t *testing.T) {
	h := newSharedPortHost(t)
	d, log := h.daemon(t, nil)
	cs := open(t, d, log, "", false, "ccb", "")
	for _, public := range []string{"0.0.0.0:9618", ""} {
		pub, err := advertisedAddress(d, cs, public, log)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := ccbserver.New(ccbserver.Config{PublicAddress: pub, Security: &security.SecurityConfig{}})
		if err != nil {
			t.Fatal(err)
		}
		ad := classad.New()
		d.PublishAd(ad)
		(&advertiser{d: d, srv: srv, myAddress: cs.advertised}).augment(ad)
		got, _ := ad.EvaluateAttrString("MyAddress")
		if sockOf(t, strings.Trim(got, "<>")) != "ccb" || !strings.HasPrefix(got, "<192.0.2.7:9618?") {
			t.Errorf("-public %q: MyAddress %q, want the shared port's address with sock=ccb", public, got)
		}
	}
}
