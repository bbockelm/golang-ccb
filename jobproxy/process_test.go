package jobproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const envProbe = "JOBPROXY_TEST_PROBE"

// probeResult is what a confined process could still do.
type probeResult struct {
	Confined string
	Read     string // the error reading a file, or ""
	Dial     string // the error connecting, or ""
	Create   string // the error creating a file, or ""
	// Syscalls is what calls the seccomp filter decides on returned.
	Syscalls map[string]string
}

// runProbe confines this process, then tries to read the file named by
// envProbe, connect to JOBPROXY_TEST_DIAL and create a file beside the
// first, and prints what happened.
func runProbe() int {
	var r probeResult
	fastOpen := fastOpenSetUp()
	// Start the runtime's poller first, as the child's listener does.
	if _, err := net.FileListener(os.NewFile(3, "held")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	how, err := confine(os.Getenv(envNoLandlock) != "")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	r.Confined = how
	if _, err := os.ReadFile(os.Getenv(envProbe)); err != nil {
		r.Read = err.Error()
	}
	if c, err := net.DialTimeout("tcp", os.Getenv("JOBPROXY_TEST_DIAL"), 5*time.Second); err != nil {
		r.Dial = err.Error()
	} else {
		_ = c.Close()
	}
	if err := os.WriteFile(os.Getenv(envProbe)+".new", []byte("x"), 0o600); err != nil {
		r.Create = err.Error()
	}
	r.Syscalls = syscallProbe()
	for k, v := range fastOpen(os.Getenv("JOBPROXY_TEST_DIAL")) {
		r.Syscalls[k] = v
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
	return 0
}

func needConfinement(t *testing.T) {
	t.Helper()
	if _, err := ConfinementAvailable(); err != nil {
		t.Skipf("no confinement on %s: %v", runtime.GOOS, err)
	}
}

// A confined process can neither read nor create files, nor connect out.
func TestConfine(t *testing.T) {
	needConfinement(t)
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte("pool token"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	// The probe's descriptor 3: a listener, as the child is given.
	held, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	heldFile, err := held.File()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = heldFile.Close() }()
	cmd := exec.Command(os.Args[0])
	cmd.ExtraFiles = []*os.File{heldFile}
	cmd.Env = childEnv(envProbe+"="+file, "JOBPROXY_TEST_DIAL="+ln.Addr().String())
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	var r probeResult
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("probe said %q: %v", out, err)
	}
	t.Logf("confined by %s", r.Confined)
	if r.Read == "" {
		t.Error("the confined process read a file")
	}
	if r.Create == "" {
		t.Error("the confined process created a file")
	}
	if r.Dial == "" && (runtime.GOOS == "darwin" || landlockNet() || strings.Contains(r.Confined, "seccomp")) {
		t.Error("the confined process connected out")
	}
	if strings.Contains(r.Confined, "seccomp") {
		checkSyscallProbe(t, r.Syscalls)
	} else if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		t.Errorf("confined by %s, without the seccomp filter", r.Confined)
	}
	if os.Getenv(envNoLandlock) != "" && strings.Contains(r.Confined, "landlock") {
		t.Errorf("confined by %s with %s set", r.Confined, envNoLandlock)
	}
}

// A child process, confined, serves the proxy through the broker: the
// socket it hands over crosses the process boundary.
func TestExecChild(t *testing.T) {
	needConfinement(t)
	reg := &Registry{}
	secret := newSecret(t)
	_, release, _ := reg.Register(secret, "slot1", os.Getuid(), "")
	defer release()
	h := &testHandler{reg: reg, names: map[string]string{"echo.test:7": echoServer(t)}}
	spawn := ExecSpawner(os.Args[0], nil, childEnv(envChild+"=confined"), nil)
	sup, addr := proxyUnder(t, h, spawn, nil)
	c, err := dialSOCKS(t, addr, secret, "echo.test:7")
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "through a confined child")
	_ = c.Close()
	c, status := dialCONNECT(t, addr, secret, "echo.test:7", "")
	if status != "HTTP/1.1 200 Connection established" {
		t.Fatalf("CONNECT: %q", status)
	}
	echoes(t, c, "and by CONNECT")
	if n := sup.Spawned(); n != 1 {
		t.Errorf("%d children, want 1", n)
	}
}

// A child started as root gives it up, and still serves.
func TestExecChildGivesUpRoot(t *testing.T) {
	needConfinement(t)
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	reg := &Registry{}
	secret := newSecret(t)
	_, release, _ := reg.Register(secret, "slot1", os.Getuid(), "")
	defer release()
	h := &testHandler{reg: reg, names: map[string]string{"echo.test:7": echoServer(t)}}
	var log bytes.Buffer
	spawn := ExecSpawner(os.Args[0], nil, childEnv(envChild+"=confined:65534:65534"),
		slog.New(slog.NewTextHandler(&log, nil)))
	_, addr := proxyUnder(t, h, spawn, nil)
	c, err := dialSOCKS(t, addr, secret, "echo.test:7")
	if err != nil {
		t.Fatalf("%v; the child said %s", err, log.String())
	}
	echoes(t, c, "from a child that gave up root")
}
