package ccbserver_test

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/security"
	htcondor "github.com/htcondor/golang-htcondor"
)

// TestGoCCBUnderCondorMaster runs the Go CCB as the pool's CCB daemon under a
// real condor_master, with the collector's built-in CCB disabled, a
// non-trivial security policy (authentication REQUIRED via FS + IDTOKENS), and
// a CCB-routed execute node. It then submits a real job and waits for it to
// complete: the submit side is public but the startd is only reachable through
// the Go CCB, so the shadow->startd connection is brokered by the Go CCB. Job
// completion proves the Go CCB serves C++ daemons seamlessly.
//
// The pool runs condor_shared_port, as pools do by default, and the broker is
// an endpoint on it with the id CCB_ARGS = -sock ccb gives it: the startd's
// CCB_ADDRESS is the shared port's address with ?sock=ccb. The restart case
// restarts the broker and runs a second job through the same CCB_ADDRESS and
// ccbid. The listen case also gives the broker -listen, which it binds and
// serves as well; the contacts still name the shared port.
//
// It runs under two policies the startd registers (CCB_REGISTER, at DAEMON)
// under: integrity required with encryption optional, and encryption required
// as `use security:recommended` sets it.
//
// The schedccb case also puts the schedd behind the Go CCB, with encryption
// required and BLOWFISH among the crypto methods, so the C++ negotiator reaches
// the schedd by a CCB_REQUEST over the family session it shares with the
// broker. The schedd's UDP RESCHEDULE resumes that session in the negotiator
// with BLOWFISH, which the negotiator then prefers for the session over TCP
// too; the broker refuses such a resumption (it holds only the AES key), and
// the negotiator negotiates a new session, which uses AES.
func TestGoCCBUnderCondorMaster(t *testing.T) {
	const (
		integrity  = "SEC_DEFAULT_INTEGRITY = REQUIRED\nSEC_DEFAULT_ENCRYPTION = OPTIONAL"
		encryption = "SEC_DEFAULT_INTEGRITY = REQUIRED\nSEC_DEFAULT_ENCRYPTION = REQUIRED"
	)
	for _, tc := range []struct {
		name string
		masterPoolOpts
	}{
		{"integrity", masterPoolOpts{policy: integrity, sharedPort: true}},
		{"encryption", masterPoolOpts{policy: encryption, sharedPort: true}},
		{"schedccb", masterPoolOpts{policy: encryption + "\nSEC_DEFAULT_CRYPTO_METHODS = AES, BLOWFISH, 3DES", sharedPort: true, privateSchedd: true}},
		{"restart", masterPoolOpts{policy: encryption, sharedPort: true, restart: true}},
		{"listen", masterPoolOpts{policy: encryption, sharedPort: true, listen: true}},
		// Shared port off: the broker serves on the command socket the master
		// creates for it (-p), and still binds nothing more.
		{"noSharedPort", masterPoolOpts{policy: encryption}},
		// The startd is given the broker's own port with ?sock=collector3, as
		// glideins are given a CCB hosted in a collector behind
		// condor_shared_port: it sends SHARED_PORT_CONNECT to the broker first.
		{"sock", masterPoolOpts{policy: encryption, sock: "collector3"}},
	} {
		t.Run(tc.name, func(t *testing.T) { testGoCCBUnderCondorMaster(t, tc.masterPoolOpts) })
	}
}

// masterPoolOpts selects how testGoCCBUnderCondorMaster's pool runs.
type masterPoolOpts struct {
	policy        string // SEC_* lines
	sharedPort    bool   // USE_SHARED_PORT, with the broker at ?sock=ccb on it
	privateSchedd bool   // the schedd is CCB-routed too
	restart       bool   // restart the broker and run a second job
	listen        bool   // give the broker -listen as well
	sock          string // without shared port: a ?sock= to add to the startd's CCB_ADDRESS
}

// testGoCCBUnderCondorMaster runs the pool.
func testGoCCBUnderCondorMaster(t *testing.T, o masterPoolOpts) {
	if _, err := exec.LookPath("condor_master"); err != nil {
		t.Skip("condor_master not found in PATH, skipping integration test")
	}
	if _, err := exec.LookPath("condor_submit"); err != nil {
		t.Skip("condor_submit not found in PATH, skipping integration test")
	}

	tmp := t.TempDir()

	// Build the Go CCB binary the master will launch as the CCB daemon.
	ccbBin := filepath.Join(tmp, "htc-ccb")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", ccbBin, "./cmd/htc-ccb")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building htc-ccb: %v\n%s", err, out)
	}

	// A non-trivial security policy: authentication REQUIRED (FS + IDTOKENS), with
	// a real pool signing key for IDTOKENS. This is the credential material the Go
	// CCB verifies registrations against.
	passwordDir := filepath.Join(tmp, "passwords.d")
	if err := os.MkdirAll(passwordDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := security.GeneratePoolSigningKey(filepath.Join(passwordDir, "POOL")); err != nil {
		t.Fatalf("generating pool signing key: %v", err)
	}

	// Fixed ports, so the daemons can name the collector and the broker
	// statically. With shared port the collector's port is the shared port, and
	// the broker is ?sock=ccb on it, as an EP's CCB_ADDRESS names it. Without,
	// the broker has a port of its own, which -p has the master create.
	collectorPort := freePort(t)
	ccbPort := freePort(t)
	listenPort := freePort(t)
	var ccbAddr, ccbArgs, sharedPort string
	if o.sharedPort {
		ccbAddr = fmt.Sprintf("127.0.0.1:%d?sock=ccb", collectorPort)
		ccbArgs = "-sock ccb"
		sharedPort = "True"
	} else {
		ccbAddr = fmt.Sprintf("127.0.0.1:%d", ccbPort)
		ccbArgs = fmt.Sprintf("-p %d", ccbPort)
		sharedPort = "False"
	}
	if o.listen {
		ccbArgs += fmt.Sprintf(" -listen 127.0.0.1:%d", listenPort)
	}
	startdCCBAddr := ccbAddr
	if o.sock != "" {
		startdCCBAddr += "?sock=" + o.sock
	}

	extra := fmt.Sprintf(`
USE_SHARED_PORT = %s
COLLECTOR_HOST = 127.0.0.1:%d

# --- Run the Go CCB as the pool's CCB daemon, and disable the collector's ---
ENABLE_CCB_SERVER = False
DAEMON_LIST = MASTER, CCB, COLLECTOR, NEGOTIATOR, SCHEDD, STARTD
DC_DAEMON_LIST = + CCB
CCB = %s
CCB_ARGS = %s
CCB_LOG = $(LOG)/CcbLog
# Registrations keep their ccbid across a restart of the broker.
CCB_SESSION_CACHE_FILE = $(SPOOL)/htc-ccb-sessions.db
# The master restarts a daemon that exits after MASTER_BACKOFF_CONSTANT
# seconds, 9 by default.
MASTER_BACKOFF_CONSTANT = 1
CCB_DEBUG = D_FULLDEBUG D_SECURITY
MAX_CCB_LOG = 10000000

# --- Force the execute node behind the Go CCB ---
# The collector/negotiator/schedd/shadow stay on the default network and are
# directly reachable; the startd is on a private network and CCB-routed, so the
# shadow must reach it through the Go CCB (standard connection reversal).
# The startd keeps a port of its own: behind the shared port, condor_shared_port
# would register with the CCB for it, and that is the same shared port the
# broker is behind.
PRIVATE_NETWORK_NAME = NET_DEFAULT
STARTD.PRIVATE_NETWORK_NAME = NET_EXEC
STARTD.USE_SHARED_PORT = False
STARTD.CCB_ADDRESS = %s
ENABLE_IPV6 = FALSE
# The daemons and the Go CCB start together; retry CCB registration quickly
# after the inevitable startup race rather than the 60s default.
CCB_RECONNECT_TIME = 2
STARTD_DEBUG = D_FULLDEBUG D_NETWORK D_SECURITY D_HOSTNAME

# --- Non-trivial security ---
SEC_DEFAULT_AUTHENTICATION = REQUIRED
CCB_LIMIT_ASN_DOWNLOAD = false
%s
SEC_DEFAULT_AUTHENTICATION_METHODS = FS, IDTOKENS
SEC_CLIENT_AUTHENTICATION_METHODS = FS, IDTOKENS
SEC_PASSWORD_DIRECTORY = %s
SEC_TOKEN_POOL_SIGNING_KEY_FILE = %s
TRUST_DOMAIN = ccb.test

# --- A tiny, fast vanilla job works ---
# Matching is normally prompt -- the negotiator cycles at startup and on the
# schedd's reschedule -- but if that first cycle lands before the startd has
# advertised, the next one is NEGOTIATOR_INTERVAL away. At the 60s default
# that makes the 150s condor_wait below a two-cycle budget, and on a loaded
# machine missing twice is enough to time out. Same reasoning as
# CCB_RECONNECT_TIME above: make the retry after the inevitable startup race
# cheap rather than inheriting a production default.
NEGOTIATOR_INTERVAL = 5
START = TRUE
SUSPEND = FALSE
CONTINUE = TRUE
PREEMPT = FALSE
KILL = FALSE
RUNBENCHMARKS = FALSE
`, sharedPort, collectorPort, ccbBin, ccbArgs, startdCCBAddr, o.policy, passwordDir, filepath.Join(passwordDir, "POOL"))
	if o.privateSchedd {
		// The negotiator, on the default network, reaches the schedd only
		// through the Go CCB.
		extra += fmt.Sprintf(`
SCHEDD.PRIVATE_NETWORK_NAME = NET_SCHEDD
SCHEDD.USE_SHARED_PORT = False
SCHEDD.CCB_ADDRESS = %s
NEGOTIATOR_DEBUG = D_FULLDEBUG D_SECURITY
`, ccbAddr)
	}

	h := htcondor.SetupCondorHarnessWithConfig(t, extra)
	defer h.Shutdown()

	configFile := h.GetConfigFile()
	logDir := h.GetLogDir()
	// The harness log dir lives under t.TempDir() and is deleted when the test
	// ends; preserve a copy to a stable path so the daemon logs can be inspected.
	defer saveLogs(t, logDir)

	// The startd must come up and register (it can only reach the collector, and
	// be reached, through the Go CCB path once CCB-routed).
	if err := h.WaitForStartd(90 * time.Second); err != nil {
		dumpLog(t, filepath.Join(logDir, "CcbLog"))
		dumpLog(t, filepath.Join(logDir, "StartLog"))
		t.Fatalf("startd did not become available via the Go CCB: %v", err)
	}

	// Confirm the Go CCB actually served the pool: its log should show a daemon
	// registering (the startd) and/or a request being brokered.
	assertGoCCBActive(t, logDir)
	ccbLog := filepath.Join(logDir, "CcbLog")
	if o.listen {
		// The -listen port is bound and answers CEDAR.
		addr := fmt.Sprintf("<127.0.0.1:%d>", listenPort)
		if got := pingTableOf(t, configFile, "-addr", addr)["DAEMON"].decision; got != "ALLOW" {
			dumpLog(t, ccbLog)
			t.Fatalf("condor_ping DAEMON on the -listen port %s: decision %q, want ALLOW", addr, got)
		}
		// The contact the startd got names the shared port, not -listen.
		re := regexp.MustCompile(`registered with CCB server ` + regexp.QuoteMeta(ccbAddr) + ` as ccbid (\S+)`)
		data, _ := os.ReadFile(filepath.Join(logDir, "StartLog"))
		m := re.FindSubmatch(data)
		if m == nil {
			dumpLog(t, filepath.Join(logDir, "StartLog"))
			t.Fatalf("the startd did not register through %s", ccbAddr)
		}
		contact, _, _ := strings.Cut(string(m[1]), "#")
		if info, err := addresses.ParseSinful(contact); err != nil || info.Port != strconv.Itoa(collectorPort) || info.SharedPortID != "ccb" {
			t.Fatalf("the startd's ccbid is %s, want the shared port 127.0.0.1:%d with sock=ccb", m[1], collectorPort)
		}
	}
	if o.sharedPort {
		// The contact the broker hands out is the address the startd was
		// given: the shared port's, with sock=ccb.
		got := waitForCCBContact(t, ccbLog)
		info, err := addresses.ParseSinful(got)
		if err != nil || !strings.HasPrefix(got, fmt.Sprintf("127.0.0.1:%d?", collectorPort)) || info.SharedPortID != "ccb" {
			t.Fatalf("Go CCB advertises %s, want the shared port 127.0.0.1:%d with sock=ccb", got, collectorPort)
		}
	}

	// Submit a trivial vanilla job and wait for it to complete. The shadow runs
	// on the (public) submit side and must reach the CCB-routed startd through
	// the Go CCB; completion proves the brokered connection works end to end.
	//
	// Force the executable (and thus a real file transfer) to exercise the CCB's
	// brokered file-transfer data path — an important, complex code path where the
	// shadow streams the sandbox to the CCB-routed starter. We transfer a small
	// shell script rather than /bin/sleep itself: macOS refuses to exec a *copied*
	// system Mach-O binary (SIP/code-signing) and stalls the starter, but a
	// transferred shell script runs fine and execs the system sleep in place.
	jobScript := filepath.Join(tmp, "ccb_job.sh")
	if err := os.WriteFile(jobScript, []byte("#!/bin/sh\nexec /bin/sleep \"$@\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	submitFile := filepath.Join(tmp, "job.sub")
	subContents := fmt.Sprintf(`
universe = vanilla
executable = %s
arguments = 1
output = %s
error = %s
should_transfer_files = YES
transfer_executable = true
when_to_transfer_output = ON_EXIT
queue 1
`, jobScript, filepath.Join(tmp, "job.out"), filepath.Join(tmp, "job.err"))
	if err := os.WriteFile(submitFile, []byte(subContents), 0600); err != nil {
		t.Fatal(err)
	}

	runJob := func(logFile string) {
		t.Helper()
		runCondor(t, configFile, 60*time.Second, "condor_submit", "-append", "log = "+logFile, submitFile)

		// condor_wait blocks until the job completes (or times out).
		runCondor(t, configFile, 180*time.Second, "condor_wait", "-wait", "150", logFile)

		// Sanity: the job log should record a termination event.
		if data, err := os.ReadFile(logFile); err != nil {
			t.Fatalf("reading job log: %v", err)
		} else if !strings.Contains(string(data), "Job terminated") {
			dumpLog(t, ccbLog)
			dumpLog(t, filepath.Join(logDir, "ShadowLog"))
			t.Fatalf("job did not terminate normally; log:\n%s", data)
		}
	}
	runJob(filepath.Join(tmp, "job.log"))
	assertBrokered(t, ccbLog, 1)
	t.Log("job completed: shadow reached the CCB-routed startd through the Go CCB")
	if o.privateSchedd {
		assertFamilySessionRenegotiated(t, logDir)
	}
	if !o.restart {
		return
	}

	// Restart the broker. condor_master starts it again on the same
	// shared-port id, so the startd's CCB_ADDRESS and its ccbid still name it.
	before := waitForCCBContact(t, ccbLog)
	restartCCB(t, ccbLog)
	if after := waitForNthCCBContact(t, ccbLog, 2); after != before {
		t.Fatalf("Go CCB advertised %s before its restart and %s after", before, after)
	}
	// The startd registers again, keeping its ccbid (from the session cache);
	// then a job runs through the restarted broker.
	waitForLogCount(t, ccbLog, "target registered", 2)
	ids := registeredCCBIDs(t, ccbLog)
	if len(ids) < 2 || ids[0] != ids[len(ids)-1] {
		t.Fatalf("the startd's ccbid changed across the restart: %q", ids)
	}
	runJob(filepath.Join(tmp, "job2.log"))
	assertBrokered(t, ccbLog, 2)
	t.Log("second job completed through the restarted Go CCB")
}

// registeredCCBIDs lists the ccbid of each "target registered" line.
func registeredCCBIDs(t *testing.T, ccbLog string) []string {
	t.Helper()
	data, _ := os.ReadFile(ccbLog)
	var ids []string
	for _, m := range regexp.MustCompile(`msg="target registered".* ccbid="([^"]+)"`).FindAllSubmatch(data, -1) {
		ids = append(ids, string(m[1]))
	}
	return ids
}

// assertBrokered checks the broker forwarded at least n requests.
func assertBrokered(t *testing.T, ccbLog string, n int) {
	t.Helper()
	data, _ := os.ReadFile(ccbLog)
	if got := strings.Count(string(data), "forwarded standard request"); got < n {
		dumpLog(t, ccbLog)
		t.Fatalf("Go CCB forwarded %d requests, want at least %d", got, n)
	}
}

// restartCCB stops the broker with SIGTERM and waits for condor_master to
// start it again.
func restartCCB(t *testing.T, ccbLog string) {
	t.Helper()
	data, err := os.ReadFile(ccbLog)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`msg="htc-ccb starting" pid=([0-9]+)`).FindAllSubmatch(data, -1)
	if len(m) != 1 {
		dumpLog(t, ccbLog)
		t.Fatalf("CcbLog shows %d starts, want 1", len(m))
	}
	pid := string(m[0][1])
	if out, err := exec.Command("kill", "-TERM", pid).CombinedOutput(); err != nil {
		t.Fatalf("kill %s: %v\n%s", pid, err, out)
	}
	t.Logf("sent SIGTERM to the Go CCB (pid %s)", pid)
	waitForLogCount(t, ccbLog, "htc-ccb starting", 2)
}

// waitForLogCount waits until substr appears n times in the log.
func waitForLogCount(t *testing.T, path, substr string, n int) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(path); err == nil && strings.Count(string(data), substr) >= n {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	dumpLog(t, path)
	t.Fatalf("%s does not show %q %d times", filepath.Base(path), substr, n)
}

// assertFamilySessionRenegotiated checks, once the job has run (so the
// negotiator reached the CCB-routed schedd), that the Go CCB read every
// command the C++ daemons sent it and refused at most one family-session
// resumption keyed on a cipher other than AES: the negotiator renegotiates
// once and then holds an AES session with the broker.
func assertFamilySessionRenegotiated(t *testing.T, logDir string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(logDir, "CcbLog"))
	if err != nil {
		t.Fatalf("reading CcbLog: %v", err)
	}
	ccbLog := string(data)
	if strings.Contains(ccbLog, "decryption failed") {
		t.Errorf("Go CCB could not decrypt a command from a C++ daemon:\n%s", grepLines(ccbLog, "decryption failed"))
	}
	refused := strings.Count(ccbLog, "cedar implements only AES-GCM, refusing the session")
	t.Logf("Go CCB refused %d non-AES family-session resumption(s)", refused)
	if refused > 1 {
		t.Errorf("Go CCB refused %d non-AES resumptions, want at most 1 (the negotiator renegotiates once):\n%s",
			refused, grepLines(ccbLog, "refusing the session"))
	}
}

// grepLines returns the lines of text containing substr.
func grepLines(text, substr string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, substr) {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

// freePort returns a currently-free TCP port on the loopback interface.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// assertGoCCBActive checks the Go CCB log shows it served the pool.
func assertGoCCBActive(t *testing.T, logDir string) {
	t.Helper()
	ccbLog := filepath.Join(logDir, "CcbLog")
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(ccbLog)
		if err == nil && strings.Contains(string(data), "target registered") {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	dumpLog(t, ccbLog)
	dumpLog(t, filepath.Join(logDir, "MasterLog"))
	dumpLog(t, filepath.Join(logDir, "StartLog"))
	t.Fatal("Go CCB log does not show any daemon registering")
}

func runCondor(t *testing.T, configFile string, timeout time.Duration, name string, args ...string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s not found: %v", name, err)
	}
	cmd := exec.Command(path, args...)
	cmd.Env = append(os.Environ(), "CONDOR_CONFIG="+configFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// saveLogs copies the harness log directory to a stable location (outside the
// test's t.TempDir, which is deleted on exit) and prints the path so the daemon
// logs -- StartLog, CcbLog, MasterLog, ShadowLog -- can be inspected afterward.
func saveLogs(t *testing.T, logDir string) {
	dest, err := os.MkdirTemp("", "ccb-itest-logs-")
	if err != nil {
		t.Logf("could not preserve logs: %v", err)
		return
	}
	if out, err := exec.Command("cp", "-a", logDir+"/.", dest).CombinedOutput(); err != nil {
		t.Logf("could not copy logs to %s: %v\n%s", dest, err, out)
		return
	}
	t.Logf("preserved HTCondor logs at: %s", dest)
}

func dumpLog(t *testing.T, path string) {
	t.Helper()
	if data, err := os.ReadFile(path); err == nil {
		t.Logf("=== %s ===\n%s", filepath.Base(path), data)
	} else {
		t.Logf("(could not read %s: %v)", path, err)
	}
}

// TestGoCCBSharedPortUnderCondorMaster runs the Go CCB as a DaemonCore daemon
// behind condor_master's shared port, with FS the only authentication method,
// and sends it DC_RECONFIG with condor_reconfig through the shared port. An
// HTCondor 25.14+ FS client binds the authentication to the shared-port id it
// dialed (?sock=), so the command being decided at all proves the broker
// accepts that binding. It is first refused, as ALLOW_ADMINISTRATOR_CCB
// excludes the caller; after the configuration admits the caller and the pool
// is reconfigured (condor_master signals the broker), it runs -- the policy
// reloaded without a restart.
//
// condor_ping -table ALL against the broker reports each level's decision
// under that policy, and each level negotiated under its own SEC_<level>_*:
// READ unauthenticated, DAEMON and the ADVERTISE_* levels (which fall back to
// SEC_DAEMON_*) encrypted -- with the same authentication, encryption,
// integrity and identity the C++ collector in the pool reports.
func TestGoCCBSharedPortUnderCondorMaster(t *testing.T) {
	for _, tool := range []string{"condor_master", "condor_reconfig", "condor_ping"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found in PATH, skipping integration test", tool)
		}
	}

	tmp := t.TempDir()
	ccbBin := filepath.Join(tmp, "htc-ccb")
	build := exec.Command("go", "build", "-buildvcs=false", "-o", ccbBin, "./cmd/htc-ccb")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building htc-ccb: %v\n%s", err, out)
	}

	extra := fmt.Sprintf(`
DAEMON_LIST = MASTER, COLLECTOR, CCB
DC_DAEMON_LIST = + CCB
ENABLE_CCB_SERVER = False
CCB = %s
CCB_LOG = $(LOG)/CcbLog
CCB_DEBUG = D_FULLDEBUG D_SECURITY
CCB_LIMIT_ASN_DOWNLOAD = false
# cedar implements only AES-GCM; the master's family session must use it.
SEC_DEFAULT_CRYPTO_METHODS = AES
SEC_DEFAULT_AUTHENTICATION_METHODS = FS
SEC_CLIENT_AUTHENTICATION_METHODS = FS
ALLOW_ADMINISTRATOR_CCB = nobody@nowhere.invalid
# Distinct per-level policies for condor_ping to report.
SEC_READ_AUTHENTICATION = NEVER
SEC_DAEMON_ENCRYPTION = REQUIRED
SEC_CLIENT_AUTHENTICATION = OPTIONAL
SEC_CLIENT_ENCRYPTION = OPTIONAL
`, ccbBin)

	h := htcondor.SetupCondorHarnessWithConfig(t, extra)
	defer h.Shutdown()
	configFile := h.GetConfigFile()
	logDir := h.GetLogDir()
	ccbLog := filepath.Join(logDir, "CcbLog")
	defer saveLogs(t, logDir)

	addr := "<" + waitForCCBContact(t, ccbLog) + ">"
	if !strings.Contains(addr, "sock=") {
		t.Fatalf("Go CCB contact %s is not a shared-port address", addr)
	}
	// Without -sock in CCB_ARGS the master makes the id up, and it changes
	// when the master restarts; the broker says so.
	if data, _ := os.ReadFile(ccbLog); !strings.Contains(string(data), "the shared-port id was generated") {
		dumpLog(t, ccbLog)
		t.Error("the Go CCB did not warn that its shared-port id was generated")
	}

	reconfigCCB := func() (string, error) {
		cmd := exec.Command("condor_reconfig", "-addr", addr)
		cmd.Env = append(os.Environ(), "CONDOR_CONFIG="+configFile)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := reconfigCCB(); err == nil {
		dumpLog(t, ccbLog)
		t.Fatalf("condor_reconfig of the Go CCB ran under ALLOW_ADMINISTRATOR_CCB = nobody, want refused:\n%s", out)
	}
	if data, _ := os.ReadFile(ccbLog); !strings.Contains(string(data), "PERMISSION DENIED") {
		dumpLog(t, ccbLog)
		t.Fatal("the Go CCB did not log the refused DC_RECONFIG as PERMISSION DENIED")
	}

	table := pingTable(t, configFile, addr)
	for _, lvl := range []string{"ALLOW", "READ", "WRITE", "NEGOTIATOR", "DAEMON", "ADVERTISE_STARTD", "ADVERTISE_SCHEDD", "ADVERTISE_MASTER"} {
		if got := table[lvl].decision; got != "ALLOW" {
			t.Errorf("condor_ping %s: decision %q, want ALLOW (table %v)", lvl, got, table)
		}
	}
	// ADMINISTRATOR_CCB admits nobody; OWNER is checked at ADMINISTRATOR; no
	// ALLOW_CONFIG is set.
	for _, lvl := range []string{"ADMINISTRATOR", "OWNER", "CONFIG"} {
		if got := table[lvl].decision; got != "FAIL" {
			t.Errorf("condor_ping %s: decision %q, want FAIL (table %v)", lvl, got, table)
		}
	}
	if got := table["READ"].auth; got != "none" {
		t.Errorf("condor_ping READ authenticated with %q, want none (SEC_READ_AUTHENTICATION = NEVER)", got)
	}
	for _, lvl := range []string{"DAEMON", "ADVERTISE_STARTD", "ADVERTISE_SCHEDD", "ADVERTISE_MASTER"} {
		if got := table[lvl].encryption; got == "none" || got == "" {
			t.Errorf("condor_ping %s: encryption %q, want encrypted (SEC_DAEMON_ENCRYPTION = REQUIRED)", lvl, got)
		}
	}
	// Every level both daemons admit negotiates as the C++ collector's does.
	// ALLOW is left out: DaemonCore relaxes the ALLOW level's authentication
	// to OPTIONAL, which golang-htcondor's per-level policy does not.
	collector := pingTableOf(t, configFile, "-type", "collector")
	for _, lvl := range []string{"READ", "WRITE", "NEGOTIATOR", "DAEMON", "ADVERTISE_STARTD", "ADVERTISE_SCHEDD", "ADVERTISE_MASTER"} {
		if got, want := table[lvl], collector[lvl]; got != want {
			t.Errorf("condor_ping %s: Go CCB %+v, C++ collector %+v", lvl, got, want)
		}
	}
	// A refused level is the broker's answer, not a command it lacks; a
	// permitted one reports the broker's own version.
	verbose := pingOut(t, configFile, "-addr", addr, "-verbose", "ADMINISTRATOR", "CONFIG", "READ")
	if strings.Count(verbose, `"DENIED"`) != 2 || strings.Contains(verbose, "CMD_NOT_FOUND") {
		t.Errorf("condor_ping ADMINISTRATOR and CONFIG were not both refused as DENIED:\n%s", verbose)
	}
	if !strings.Contains(verbose, "BuildID: htc-ccb") {
		t.Errorf("condor_ping READ did not report the Go CCB's version:\n%s", verbose)
	}

	// Admit the caller, and reconfigure the pool: condor_master signals the
	// broker, which rebuilds its policy.
	f, err := os.OpenFile(configFile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\nALLOW_ADMINISTRATOR_CCB = *\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	runCondor(t, configFile, 30*time.Second, "condor_reconfig")

	deadline := time.Now().Add(30 * time.Second)
	for {
		out, err := reconfigCCB()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			dumpLog(t, ccbLog)
			t.Fatalf("condor_reconfig of the Go CCB still refused after the pool reconfig admitted the caller: %v\n%s", err, out)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if data, _ := os.ReadFile(ccbLog); !strings.Contains(string(data), "DC_RECONFIG received") {
		dumpLog(t, ccbLog)
		t.Fatal("the Go CCB did not log running DC_RECONFIG")
	}
	if got := pingTable(t, configFile, addr)["ADMINISTRATOR"].decision; got != "ALLOW" {
		t.Errorf("condor_ping ADMINISTRATOR after admitting the caller: decision %q, want ALLOW", got)
	}
}

// TestGoCCBSelfRegisteredSock runs the Go CCB outside condor_master on a host
// whose master runs condor_shared_port. It registers its own endpoint there
// under exactly -sock, as a DaemonCore daemon does, and advertises the shared
// port's address with that id. condor_ping reaches it there with FS, which an
// HTCondor 25.14+ client binds to the id it dialed: the broker must check the
// binding against -sock, not against the id golang-htcondor first registered.
// Its collector ad's MyAddress names -sock too.
func TestGoCCBSelfRegisteredSock(t *testing.T) {
	for _, tool := range []string{"condor_master", "condor_ping"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found in PATH, skipping integration test", tool)
		}
	}
	tmp := t.TempDir()
	ccbBin := filepath.Join(tmp, "htc-ccb")
	if out, err := exec.Command("go", "build", "-buildvcs=false", "-o", ccbBin, "./cmd/htc-ccb").CombinedOutput(); err != nil {
		t.Fatalf("building htc-ccb: %v\n%s", err, out)
	}
	// A Unix socket path is limited to about 100 bytes, which the harness's
	// directories on macOS exceed; give the pool a short socket directory.
	sockDir, err := os.MkdirTemp("", "ds")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	h := htcondor.SetupCondorHarnessWithConfig(t, `
DAEMON_LIST = MASTER, COLLECTOR
DAEMON_SOCKET_DIR = `+sockDir+`
CCB_ADVERTISE = true
CCB_LOG = $(LOG)/CcbLog
CCB_DEBUG = D_FULLDEBUG D_SECURITY
CCB_LIMIT_ASN_DOWNLOAD = false
SEC_DEFAULT_CRYPTO_METHODS = AES
SEC_DEFAULT_AUTHENTICATION_METHODS = FS
SEC_CLIENT_AUTHENTICATION_METHODS = FS
SEC_DAEMON_AUTHENTICATION = REQUIRED
`)
	defer h.Shutdown()
	configFile := h.GetConfigFile()
	logDir := h.GetLogDir()
	ccbLog := filepath.Join(logDir, "CcbLog")
	defer saveLogs(t, logDir)

	cmd := exec.Command(ccbBin, "-sock", "ccbsolo")
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "CONDOR_INHERIT=") && !strings.HasPrefix(kv, "CONDOR_PRIVATE_INHERIT=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	// The harness's COLLECTOR_HOST names port 0, which its C++ daemons
	// resolve through the collector's address file.
	cmd.Env = append(cmd.Env, "CONDOR_CONFIG="+configFile, "_CONDOR_COLLECTOR_HOST="+h.GetCollectorAddr())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	}()

	contact := waitForCCBContact(t, ccbLog)
	if info, err := addresses.ParseSinful(contact); err != nil || info.SharedPortID != "ccbsolo" {
		dumpLog(t, ccbLog)
		t.Fatalf("Go CCB advertises %s, want sock=ccbsolo", contact)
	}
	row := pingTableOf(t, configFile, "-addr", "<"+contact+">")["DAEMON"]
	if row.decision != "ALLOW" || row.auth != "FS" {
		dumpLog(t, ccbLog)
		t.Fatalf("condor_ping DAEMON through the shared port: %+v, want ALLOW with FS", row)
	}

	var myAddress string
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		myAddress = strings.TrimSpace(runCondor(t, configFile, 30*time.Second,
			"condor_status", "-any", "-constraint", `MyType == "CCB"`, "-af", "MyAddress"))
		if myAddress != "" {
			break
		}
	}
	if info, err := addresses.ParseSinful(myAddress); err != nil || info.SharedPortID != "ccbsolo" {
		dumpLog(t, ccbLog)
		t.Fatalf("the CCB ad's MyAddress is %q, want sock=ccbsolo", myAddress)
	}
}

// pingRow is one level's row of condor_ping -table.
type pingRow struct {
	auth, encryption, integrity, decision, identity string
}

// pingTable runs condor_ping -table ALL against addr and returns its rows by
// level.
func pingTable(t *testing.T, configFile, addr string) map[string]pingRow {
	t.Helper()
	return pingTableOf(t, configFile, "-addr", addr)
}

// pingTableOf runs condor_ping -table ALL against the daemon target names and
// returns its rows by level.
func pingTableOf(t *testing.T, configFile string, target ...string) map[string]pingRow {
	t.Helper()
	out := pingOut(t, configFile, append(target, "-table", "ALL")...)
	rows := map[string]pingRow{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[0] == "Instruction" {
			continue
		}
		rows[f[0]] = pingRow{auth: f[1], encryption: f[2], integrity: f[3], decision: f[4], identity: f[5]}
	}
	if len(rows) == 0 {
		t.Fatalf("condor_ping printed no table:\n%s", out)
	}
	return rows
}

// pingOut runs condor_ping with args and returns its output. condor_ping exits
// non-zero when any level fails, so its exit status is not checked.
func pingOut(t *testing.T, configFile string, args ...string) string {
	t.Helper()
	cmd := exec.Command("condor_ping", args...)
	cmd.Env = append(os.Environ(), "CONDOR_CONFIG="+configFile)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// waitForCCBContact waits for the Go CCB to log the shared-port address it
// advertises and returns it (host:port?sock=...).
func waitForCCBContact(t *testing.T, ccbLog string) string {
	t.Helper()
	return waitForNthCCBContact(t, ccbLog, 1)
}

// waitForNthCCBContact returns the shared-port address the Go CCB logged the
// nth time it started.
func waitForNthCCBContact(t *testing.T, ccbLog string, n int) string {
	t.Helper()
	re := regexp.MustCompile(`advertising shared-port CCB contact.*address=([^ \n]+)`)
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(ccbLog); err == nil {
			if m := re.FindAllSubmatch(data, -1); len(m) >= n {
				return strings.Trim(string(m[n-1][1]), `"<>`)
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	dumpLog(t, ccbLog)
	t.Fatal("Go CCB did not log a shared-port contact")
	return ""
}
