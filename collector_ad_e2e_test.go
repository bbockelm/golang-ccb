package ccbserver

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// startCondorCollector runs a real condor_collector on a loopback port with
// an open policy, returning its address and the CONDOR_CONFIG the HTCondor
// tools need to query it.
func startCondorCollector(t *testing.T) (addr, condorConfig string) {
	t.Helper()
	dir := t.TempDir()
	port := freePort(t)
	addr = fmt.Sprintf("127.0.0.1:%d", port)
	for _, d := range []string{"log", "spool", "lock", "run"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	condorConfig = filepath.Join(dir, "condor_config")
	cfg := fmt.Sprintf(`LOG = %[1]s/log
SPOOL = %[1]s/spool
LOCK = %[1]s/lock
RUN = %[1]s/run
LOCAL_CONFIG_FILE =
LOCAL_CONFIG_DIR =
CONDOR_HOST = 127.0.0.1
COLLECTOR_HOST = %[2]s
NETWORK_INTERFACE = 127.0.0.1
USE_SHARED_PORT = false
SEC_DEFAULT_AUTHENTICATION = OPTIONAL
CCB_LIMIT_ASN_DOWNLOAD = false
SEC_DEFAULT_ENCRYPTION = OPTIONAL
SEC_DEFAULT_INTEGRITY = OPTIONAL
ALLOW_READ = *
ALLOW_WRITE = *
ALLOW_DAEMON = *
ALLOW_ADMINISTRATOR = *
ALLOW_ADVERTISE_MASTER = *
ALLOW_ADVERTISE_STARTD = *
ALLOW_ADVERTISE_SCHEDD = *
`, dir, addr)
	if err := os.WriteFile(condorConfig, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "condor_collector", "-f", "-p", fmt.Sprint(port))
	cmd.Env = append(os.Environ(), "CONDOR_CONFIG="+condorConfig)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("starting condor_collector: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			if b, err := os.ReadFile(filepath.Join(dir, "log", "CollectorLog")); err == nil {
				t.Logf("CollectorLog:\n%s", b)
			}
		}
	})
	deadline := time.Now().Add(20 * time.Second)
	for {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return addr, condorConfig
		}
		if time.Now().After(deadline) {
			t.Fatalf("condor_collector at %s did not start listening in time", addr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestBinaryAdInCondorStatus: the htc-ccb daemon's ad reaches a real
// collector, `condor_status -subsystem CCB` lists it, and its statistics
// follow the broker: a target that registers shows up in the next update.
func TestBinaryAdInCondorStatus(t *testing.T) {
	for _, tool := range []string{"condor_collector", "condor_status"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found in PATH, skipping", tool)
		}
	}
	if testing.Short() {
		t.Skip("process-level test skipped under -short")
	}
	coll, condorConfig := startCondorCollector(t)
	bin := buildCCBBinary(t)
	addr := launchCCBBinary(t, bin, "COLLECTOR_HOST = "+coll+"\nCCB_UPDATE_INTERVAL = 1\nCCB_NAME = ccb-e2e@example.org")
	_, stopTgt := startEchoTarget(t, addr)
	defer stopTgt()

	var out string
	deadline := time.Now().Add(30 * time.Second)
	for {
		cmd := exec.Command("condor_status", "-subsystem", "CCB", "-af", "Name", "MyType", "MyAddress", "CCBEndpointsConnected")
		cmd.Env = append(os.Environ(), "CONDOR_CONFIG="+condorConfig)
		b, err := cmd.CombinedOutput()
		out = strings.TrimSpace(string(b))
		if err == nil && out == fmt.Sprintf("ccb-e2e@example.org CCB <%s> 1", addr) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("condor_status -subsystem CCB never showed the broker with its target; last output: %q", out)
		}
		time.Sleep(250 * time.Millisecond)
	}
}
