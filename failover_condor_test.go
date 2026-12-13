package ccbserver_test

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	htcondor "github.com/htcondor/golang-htcondor"
)

// TestTunnelFailoverWithCondor runs the active-active inbound tunnel against
// real HTCondor: a schedd behind an inside htc-ccb with two outside brokers,
// reached by condor_ping through either, while one and then the other outside
// broker is killed. The schedd registers once and advertises one address
// throughout.
//
// It needs HTCondor 26.0.1 or later on PATH (the release whose clients follow
// nested CCB contacts). HTC_CCB_TEST_BINARY names an htc-ccb binary to use
// instead of building one, for running the compiled test where there is no Go
// toolchain.
func TestTunnelFailoverWithCondor(t *testing.T) {
	for _, tool := range []string{"condor_master", "condor_ping", "condor_status", "condor_version"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found in PATH", tool)
		}
	}
	if v := condorVersion(t); slices.Compare(v[:], []int{26, 0, 1}) < 0 {
		t.Skipf("HTCondor %d.%d.%d does not follow nested CCB contacts; need 26.0.1 or later", v[0], v[1], v[2])
	}

	tmp := t.TempDir()
	ccbBin := os.Getenv("HTC_CCB_TEST_BINARY")
	if ccbBin == "" {
		ccbBin = filepath.Join(tmp, "htc-ccb")
		if out, err := exec.Command("go", "build", "-buildvcs=false", "-o", ccbBin, "./cmd/htc-ccb").CombinedOutput(); err != nil {
			t.Fatalf("building htc-ccb: %v\n%s", err, out)
		}
	}

	// The brokers' own configuration: open policy, FS, which the
	// harness's daemons and tools also offer.
	brokerDir := filepath.Join(tmp, "brokers")
	if err := os.MkdirAll(brokerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	brokerConfig := filepath.Join(brokerDir, "condor_config")
	if err := os.WriteFile(brokerConfig, []byte(fmt.Sprintf(`
LOG = %s
ENABLE_IPV6 = FALSE
SEC_DEFAULT_AUTHENTICATION = REQUIRED
CCB_LIMIT_ASN_DOWNLOAD = false
SEC_DEFAULT_AUTHENTICATION_METHODS = FS
SEC_CLIENT_AUTHENTICATION_METHODS = FS
ALLOW_READ = *
ALLOW_WRITE = *
ALLOW_DAEMON = *
ALLOW_ADMINISTRATOR = *
CCB_DEBUG = D_FULLDEBUG
`, brokerDir)), 0o644); err != nil {
		t.Fatal(err)
	}
	addrA := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	addrB := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	addrI := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	start := func(name, addr string, env ...string) *exec.Cmd {
		cmd := exec.Command(ccbBin, "-listen", addr, "-public", addr)
		cmd.Env = append(append(os.Environ(),
			"CONDOR_CONFIG="+brokerConfig,
			"_CONDOR_CCB_LOG="+filepath.Join(brokerDir, "Ccb"+name)), env...)
		if err := cmd.Start(); err != nil {
			t.Fatalf("starting broker %s: %v", name, err)
		}
		t.Cleanup(func() { stopProcess(cmd) })
		return cmd
	}
	a := start("A", addrA)
	b := start("B", addrB)
	start("I", addrI, "_CONDOR_CCB_OUTBOUND_NEXT_HOP="+addrA+" "+addrB)
	insideLog := filepath.Join(brokerDir, "CcbI")
	waitForLog(t, insideLog, "inside CCB tunnel-ready")

	h := htcondor.SetupCondorHarnessWithConfig(t, fmt.Sprintf(`
USE_SHARED_PORT = False
DAEMON_LIST = MASTER, COLLECTOR, SCHEDD
COLLECTOR_HOST = 127.0.0.1:%d
ENABLE_IPV6 = FALSE
CCB_RECONNECT_TIME = 2
SCHEDD.CCB_ADDRESS = %s
SCHEDD.PRIVATE_NETWORK_NAME = NET_SCHEDD
`, freePort(t), addrI))
	defer h.Shutdown()
	config := h.GetConfigFile()
	defer func() {
		if t.Failed() {
			for _, f := range []string{"CcbA", "CcbA2", "CcbB", "CcbI"} {
				dumpLog(t, filepath.Join(brokerDir, f))
			}
			dumpLog(t, filepath.Join(h.GetLogDir(), "ScheddLog"))
		}
	}()

	// The schedd's public address, from its ad, once it lists both paths.
	var schedd string
	deadline := time.Now().Add(90 * time.Second)
	for {
		out, _ := condorCmd(config, "condor_status", "-schedd", "-af", "MyAddress").CombinedOutput()
		schedd = strings.TrimSpace(string(out))
		if ccbids := sinfulCCBID(schedd); len(strings.Fields(ccbids)) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the schedd never advertised a contact through both outside brokers; last: %q", schedd)
		}
		time.Sleep(200 * time.Millisecond)
	}
	ccbids := strings.Fields(sinfulCCBID(schedd))
	if !strings.HasPrefix(ccbids[0], addrA+"#") || !strings.HasPrefix(ccbids[1], addrB+"#") {
		t.Fatalf("schedd CCB contact %q, want one through %s then one through %s", ccbids, addrA, addrB)
	}
	t.Logf("schedd advertises %s", schedd)

	ping := func(phase string, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			cmd := condorCmd(config, "condor_ping", "-address", schedd, "READ")
			cmd.Env = append(cmd.Env, "_CONDOR_TOOLS_ASSUME_FIREWALLS=TRUE")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: condor_ping %d of %d: %v\n%s", phase, i+1, n, err, out)
			}
		}
	}
	// The client tries the contacts in random order; enough pings that both
	// orders come up.
	ping("both brokers up", 4)

	// relayed counts the requests an outside broker forwarded into the tunnel.
	relayed := func(name string) int {
		return strings.Count(readFile(filepath.Join(brokerDir, "Ccb"+name)), "forwarded proxy request")
	}
	stopProcess(a)
	before := relayed("B")
	ping("broker A dead", 8)
	if n := relayed("B") - before; n < 8 {
		t.Fatalf("broker B forwarded %d requests while A was dead, want at least 8", n)
	}

	start("A2", addrA)
	waitForLog(t, insideLog, "upstream registration resumed")
	stopProcess(b)
	ping("broker A back, broker B dead", 8)
	if n := relayed("A2"); n < 8 {
		t.Fatalf("the restarted broker A forwarded %d requests, want at least 8", n)
	}

	if got := sinfulCCBID(strings.TrimSpace(string(must(condorCmd(config, "condor_status", "-schedd", "-af", "MyAddress").CombinedOutput())))); got != strings.Join(ccbids, " ") {
		t.Fatalf("the schedd's contact changed to %q, was %q", got, strings.Join(ccbids, " "))
	}
	if n := strings.Count(readFile(filepath.Join(h.GetLogDir(), "ScheddLog")), "CCBListener: registered with CCB server"); n != 1 {
		t.Fatalf("the schedd registered with the inside broker %d times, want 1", n)
	}
}

func condorCmd(config, name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "CONDOR_CONFIG="+config)
	return cmd
}

func must(out []byte, _ error) []byte { return out }

func readFile(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

// stopProcess kills a broker the way a crash would and reaps it. Idempotent.
func stopProcess(cmd *exec.Cmd) {
	if cmd.ProcessState != nil {
		return
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
}

func waitForLog(t *testing.T, path, substr string) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for !strings.Contains(readFile(path), substr) {
		if time.Now().After(deadline) {
			dumpLog(t, path)
			t.Fatalf("%s never logged %q", filepath.Base(path), substr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// sinfulCCBID returns the CCBID parameter of a sinful string.
func sinfulCCBID(sinful string) string {
	_, q, ok := strings.Cut(strings.Trim(sinful, "<>"), "?")
	if !ok {
		return ""
	}
	v, err := url.ParseQuery(q)
	if err != nil {
		return ""
	}
	return v.Get("CCBID")
}

// condorVersion returns the version condor_version reports.
func condorVersion(t *testing.T) [3]int {
	t.Helper()
	out, err := exec.Command("condor_version").CombinedOutput()
	if err != nil {
		t.Skipf("condor_version: %v", err)
	}
	m := regexp.MustCompile(`\$CondorVersion: (\d+)\.(\d+)\.(\d+)`).FindSubmatch(out)
	if m == nil {
		t.Skipf("cannot read a version from condor_version: %s", out)
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(string(m[i+1]))
	}
	return v
}
