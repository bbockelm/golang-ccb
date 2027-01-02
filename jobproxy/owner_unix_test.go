//go:build unix

package jobproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// envDialer runs the test binary as a client: it connects to the address
// in it, prints its end's address and holds the connection until its
// standard input closes.
const envDialer = "JOBPROXY_TEST_DIALER"

func runDialer(addr string) int {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(c.LocalAddr().String())
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = c.Close()
	return 0
}

// The real lookup, with its arguments as the broker passes them, finds the
// user of a client that is not root, and refuses root's own.
func TestSocketOwnerOfAnotherUser(t *testing.T) {
	if socketOwner == nil {
		t.Skip("no owner lookup here")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root to run a client as another user")
	}
	const nobody = 65534
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	server := unmapAP(ln.Addr().(*net.TCPAddr).AddrPort())
	// The test binary's own directory is root's alone.
	bin := filepath.Join(openDir(t), "jobproxy.test")
	if err := copyFile(os.Args[0], bin); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin)
	cmd.Env = []string{envDialer + "=" + server.String()}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
	cmd.Stderr = os.Stderr
	hold, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Close(); _ = cmd.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("the client: %v", err)
	}
	client, err := netip.ParseAddrPort(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	// As the broker calls it: the client's end, then the proxy's address.
	if uid, err := socketOwner(unmapAP(client), server); err != nil || uid != nobody {
		t.Errorf("owner of %v: %d, %v, want %d", client, uid, err, nobody)
	}
	// The broker's own end, the same addresses the other way round, is
	// root's.
	if uid, err := socketOwner(server, unmapAP(client)); err == nil {
		t.Errorf("owner of the proxy's end: %d, want a refusal", uid)
	}
}

// openDir is a new directory any user may read and search.
func openDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "jobproxy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // for another user to run a copy of the test binary
		t.Fatal(err)
	}
	return dir
}

func copyFile(from, to string) error {
	b, err := os.ReadFile(from) //nolint:gosec // the test binary
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o755) //nolint:gosec // to be run by another user
}
