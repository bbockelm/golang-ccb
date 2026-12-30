//go:build unix

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestSockNamesTheSelfRegisteredEndpoint runs the broker as condor_master runs
// a daemon that it starts as another user: with -sock, but with no endpoint
// handed over in CONDOR_INHERIT. The broker must bind the endpoint itself
// under that name, which OUTBOUND_CCB_ADDRESS names, not a generated one.
func TestSockNamesTheSelfRegisteredEndpoint(t *testing.T) {
	if os.Getenv("HTC_CCB_SOCK_TEST_CHILD") == "1" {
		os.Args = []string{"htc-ccb", "-sock", "ccb"}
		main()
		return
	}

	dir := t.TempDir()
	// A socket's path has room for about 100 bytes, less than a temporary
	// directory's path on macOS.
	sockDir, err := os.MkdirTemp("/tmp", "ccbs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	adFile := filepath.Join(dir, "shared_port_ad")
	if err := os.WriteFile(adFile, []byte(`MyAddress = "<127.0.0.1:9618?addrs=127.0.0.1-9618>"`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "condor_config")
	body := "LOG = " + dir + "\nLOCK = " + dir + "\nSPOOL = " + dir + "\nRUN = " + dir + "\n" +
		"CCB_LOG = $(LOG)/CcbLog\nUSE_SHARED_PORT = True\n" +
		"SHARED_PORT_DAEMON_AD_FILE = " + adFile + "\nDAEMON_SOCKET_DIR = " + sockDir + "\n"
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestSockNamesTheSelfRegisteredEndpoint$") //nolint:gosec // G204: the test binary itself
	cmd.Env = append(os.Environ(), "HTC_CCB_SOCK_TEST_CHILD=1", "CONDOR_CONFIG="+config,
		"CONDOR_INHERIT=")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	want := filepath.Join(sockDir, "ccb")
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if fi, err := os.Lstat(want); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	entries, _ := os.ReadDir(sockDir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	log, _ := os.ReadFile(filepath.Join(dir, "CcbLog"))
	t.Fatalf("no endpoint named ccb in %s; it holds %v\nCcbLog:\n%s", sockDir, names, log)
}
