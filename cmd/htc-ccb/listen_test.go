package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"
	"github.com/htcondor/golang-htcondor/logging"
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

// TestCommandSocketJoinsSharedPort: a broker with no master, on a host with a
// condor_shared_port, registers there under the fixed id "ccb", advertises the
// shared port's address with sock=ccb, and binds no TCP port, even with
// -listen given.
func TestCommandSocketJoinsSharedPort(t *testing.T) {
	h := newSharedPortHost(t)
	d, log := h.daemon(t, nil)
	cs, err := openCommandSocket(d, "127.0.0.1:0", true, "", false, log)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.ln.Close()
	if _, tcp := cs.ln.Addr().(*net.TCPAddr); tcp {
		t.Fatalf("command socket is TCP %s, want the shared-port endpoint", cs.ln.Addr())
	}
	if cs.sharedPortID != defaultSharedPortID {
		t.Errorf("shared-port id %q, want %q", cs.sharedPortID, defaultSharedPortID)
	}
	if _, err := os.Stat(filepath.Join(h.lock, "daemon_sock", "ccb")); err != nil {
		t.Errorf("no endpoint in the shared-port socket directory: %v", err)
	}
	pub, err := advertisedAddress(d, cs, "", log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "192.0.2.7:9618?") || !strings.Contains(pub, "sock=ccb") || !strings.Contains(pub, "alias=cm.example.org") {
		t.Errorf("advertised %q, want the shared port's address with sock=ccb", pub)
	}
	if !strings.Contains(h.logText(t), "-listen (CCB_LISTEN) is ignored") {
		t.Errorf("ignoring -listen was not logged:\n%s", h.logText(t))
	}

	// A second broker may not take the id from the running one.
	d2, log2 := h.daemon(t, nil)
	if cs2, err := openCommandSocket(d2, "127.0.0.1:0", false, "", false, log2); err == nil {
		_ = cs2.ln.Close()
		t.Fatal("a second broker took the shared-port id of a running one")
	} else if !strings.Contains(err.Error(), "held by a running daemon") {
		t.Errorf("second broker: %v", err)
	}
	// It may take one of its own.
	cs3, err := openCommandSocket(d2, "127.0.0.1:0", false, "ccb2", false, log2)
	if err != nil {
		t.Fatal(err)
	}
	defer cs3.ln.Close()
	if cs3.sharedPortID != "ccb2" || !strings.Contains(cs3.advertised, "sock=ccb2") {
		t.Errorf("-sock ccb2 gave id %q, address %q", cs3.sharedPortID, cs3.advertised)
	}
}

// TestCommandSocketReplacesStaleEndpoint: the socket a stopped broker left
// behind is not in use, so a restarted broker takes the same id, and with it
// the same contact.
func TestCommandSocketReplacesStaleEndpoint(t *testing.T) {
	h := newSharedPortHost(t)
	dir := filepath.Join(h.lock, "daemon_sock")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "ccb"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()

	d, log := h.daemon(t, nil)
	cs, err := openCommandSocket(d, "127.0.0.1:0", false, "", false, log)
	if err != nil {
		t.Fatalf("restarted broker could not take its id back: %v", err)
	}
	defer cs.ln.Close()
	if cs.sharedPortID != "ccb" {
		t.Errorf("shared-port id %q, want ccb", cs.sharedPortID)
	}
}

// TestCommandSocketAlone: with shared port off, or no shared-port server on
// the host, the broker binds -listen.
func TestCommandSocketAlone(t *testing.T) {
	for name, knobs := range map[string]map[string]string{
		"shared port off":       {"USE_SHARED_PORT": "false"},
		"CCB shared port off":   {"CCB_USE_SHARED_PORT": "false"},
		"no shared-port server": {"SHARED_PORT_DAEMON_AD_FILE": "/nonexistent/shared_port_ad"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSharedPortHost(t)
			d, log := h.daemon(t, knobs)
			cs, err := openCommandSocket(d, "127.0.0.1:0", true, "", false, log)
			if err != nil {
				t.Fatal(err)
			}
			defer cs.ln.Close()
			if _, tcp := cs.ln.Addr().(*net.TCPAddr); !tcp || cs.sharedPortID != "" {
				t.Fatalf("command socket %s (id %q), want the -listen TCP port", cs.ln.Addr(), cs.sharedPortID)
			}
			if strings.Contains(h.logText(t), "is ignored") {
				t.Errorf("-listen reported ignored while bound:\n%s", h.logText(t))
			}
		})
	}
}

// TestPublicWithoutSockWarns: behind the shared port, a -public with no
// ?sock= reaches the shared port's default daemon, so it is warned about; it
// is still what is advertised.
func TestPublicWithoutSockWarns(t *testing.T) {
	h := newSharedPortHost(t)
	d, log := h.daemon(t, nil)
	cs, err := openCommandSocket(d, "", false, "", false, log)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.ln.Close()
	if pub, _ := advertisedAddress(d, cs, "ccb.example.org:9618?sock=ccb", log); pub != "ccb.example.org:9618?sock=ccb" {
		t.Errorf("advertised %q, want -public", pub)
	}
	if strings.Contains(h.logText(t), "-public has no ?sock=") {
		t.Error("warned about a -public that carries ?sock=")
	}
	if pub, _ := advertisedAddress(d, cs, "ccb.example.org:9618", log); pub != "ccb.example.org:9618" {
		t.Errorf("advertised %q, want -public", pub)
	}
	if !strings.Contains(h.logText(t), "-public has no ?sock=") {
		t.Error("no warning for a -public without ?sock= behind the shared port")
	}
}

func TestGeneratedSharedPortID(t *testing.T) {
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
