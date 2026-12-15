package sshcarrier

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// waitFor fails the test if ch stays silent. The bound is for a hang; nothing
// is timed by it.
func waitFor[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// Every jump host's connection ends with the pipe that went through it, and
// with a dial that got only part of the way.
func TestJumpHostsAreReleased(t *testing.T) {
	outer := newTestSSHServer(t, echo)
	mid := newTestSSHServer(t, echo)
	target := newTestSSHServer(t, echo)
	trusted := fixedHostKeys(target.hostKey, mid.hostKey, outer.hostKey)

	chain := func() Config {
		cfg := target.config("relay")
		cfg.ProxyJump = []string{outer.addr, mid.addr}
		cfg.HostKeyCallback = trusted
		cfg.authOverride = []ssh.AuthMethod{ssh.PublicKeys(target.clientKey, mid.clientKey, outer.clientKey)}
		return cfg
	}
	released := func(t *testing.T) {
		t.Helper()
		waitFor(t, mid.gone, "the second jump host's connection to close")
		waitFor(t, outer.gone, "the first jump host's connection to close")
	}

	t.Run("closed", func(t *testing.T) {
		c, err := Dial(t.Context(), chain())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		released(t)
	})
	t.Run("destination refused", func(t *testing.T) {
		cfg := chain()
		cfg.HostKeyCallback = fixedHostKeys(mid.hostKey, outer.hostKey)
		if _, err := Dial(t.Context(), cfg); err == nil {
			t.Fatal("reached a destination whose key is unknown")
		}
		released(t)
	})
	t.Run("destination unreachable", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cfg := chain()
		cfg.Addr = ln.Addr().String()
		_ = ln.Close()
		if _, err := Dial(t.Context(), cfg); err == nil {
			t.Fatal("dialed a closed port")
		}
		released(t)
	})
	t.Run("staging failed", func(t *testing.T) {
		// echo does not answer the platform probe.
		if _, err := DialStaged(t.Context(), chain(), StageConfig{}); err == nil {
			t.Fatal("staged on a host that did not say what it is")
		}
		released(t)
	})
}

// stallConn is a connection whose link can stop taking bytes: past its limit,
// a Write blocks until the conn is closed, as a TCP one does with a full
// socket buffer.
type stallConn struct {
	net.Conn
	limit  atomic.Int64 // bytes until the stall; negative is none
	writes atomic.Int64

	stuck     chan struct{} // closed when a Write blocks
	stuckOnce sync.Once
	closed    chan struct{}
	closeOnce sync.Once
	// atClose is writes as it was when the conn was closed.
	atClose int64
}

func (c *stallConn) Write(p []byte) (int, error) {
	if c.limit.Load() >= 0 && c.limit.Add(-int64(len(p))) < 0 {
		c.limit.Store(0)
		c.stuckOnce.Do(func() { close(c.stuck) })
		<-c.closed
		return 0, net.ErrClosed
	}
	c.writes.Add(1)
	return c.Conn.Write(p)
}

func (c *stallConn) Close() error {
	c.closeOnce.Do(func() {
		c.atClose = c.writes.Load()
		close(c.closed)
	})
	return c.Conn.Close()
}

// stallableClient logs in to s over a link that can be stalled.
func stallableClient(t *testing.T, s *testSSHServer) (*ssh.Client, *stallConn) {
	t.Helper()
	tcp, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	link := &stallConn{Conn: tcp, stuck: make(chan struct{}), closed: make(chan struct{})}
	link.limit.Store(-1)
	t.Cleanup(func() { _ = link.Close() })
	c, chans, reqs, err := ssh.NewClientConn(link, s.addr, &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(s.clientKey)},
		HostKeyCallback: ssh.FixedHostKey(s.hostKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	return ssh.NewClient(c, chans, reqs), link
}

// viaStallable logs in to target through bastion, over a link to the bastion
// that can be stalled.
func viaStallable(t *testing.T, bastion, target *testSSHServer) (*ssh.Client, *stallConn) {
	t.Helper()
	jump, link := stallableClient(t, bastion)
	client, err := dialVia(t.Context(), jump, target.addr, "tester", ssh.FixedHostKey(target.hostKey),
		func(user string) *ssh.ClientConfig {
			return &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(target.clientKey)}}
		}, "")
	if err != nil {
		t.Fatal(err)
	}
	return client, link
}

func discard(_ string, stdin io.Reader, _, _ io.Writer) int {
	_, _ = io.Copy(io.Discard, stdin)
	return 0
}

// Close returns, and ends the Write, when the link has stopped taking bytes.
func TestCloseOnAStalledLink(t *testing.T) {
	for name, connect := range map[string]func(*testing.T, *testSSHServer) (*ssh.Client, *stallConn){
		"direct": stallableClient,
		"through a bastion": func(t *testing.T, s *testSSHServer) (*ssh.Client, *stallConn) {
			return viaStallable(t, newTestSSHServer(t, echo), s)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestSSHServer(t, discard)
			client, link := connect(t, s)
			conn, err := Start(client, s.config("relay"))
			if err != nil {
				t.Fatal(err)
			}

			link.limit.Store(0)
			wrote := make(chan error, 1)
			go func() {
				_, err := conn.Write([]byte("stuck"))
				wrote <- err
			}()
			waitFor(t, link.stuck, "the Write to block in the link")

			closed := make(chan error, 1)
			go func() { closed <- conn.Close() }()
			if err := waitFor(t, closed, "Close on a stalled link"); err == nil {
				t.Error("Close did not say that the far side was not told")
			}
			if err := waitFor(t, wrote, "the blocked Write to end"); err == nil {
				t.Error("the Write reported success on a link that took nothing")
			}
		})
	}
}

// A stalled upload ends with its context: its session's close must not wait
// for the stalled bytes either.
func TestUploadOnAStalledLinkEndsWithItsContext(t *testing.T) {
	client, link := stallableClient(t, newTestSSHServer(t, discard))
	link.limit.Store(64 << 10) // the session starts, and its stdin stalls

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- upload(ctx, client, "/staged/htc-ccb", make([]byte, 1<<20)) }()
	waitFor(t, link.stuck, "the upload to block in the link")
	cancel()
	if err := waitFor(t, done, "the canceled upload"); !errors.Is(err, context.Canceled) {
		t.Errorf("upload = %v, want context.Canceled", err)
	}
}

// On a healthy link the far side is told: the command reads everything
// written, then EOF, and the channel is closed before the connection drops.
func TestCloseOnAHealthyLinkIsClean(t *testing.T) {
	for name, connect := range map[string]func(*testing.T, *testSSHServer) (*ssh.Client, *stallConn){
		"direct": stallableClient,
		"through a bastion": func(t *testing.T, s *testSSHServer) (*ssh.Client, *stallConn) {
			return viaStallable(t, newTestSSHServer(t, echo), s)
		},
	} {
		t.Run(name, func(t *testing.T) {
			type read struct {
				body []byte
				err  error
			}
			first := make(chan struct{})
			stdin := make(chan read, 1)
			s := newTestSSHServer(t, func(_ string, in io.Reader, _, _ io.Writer) int {
				head := make([]byte, 1)
				_, _ = io.ReadFull(in, head)
				close(first)
				rest, err := io.ReadAll(in)
				stdin <- read{append(head, rest...), err}
				return 0
			})
			client, link := connect(t, s)
			conn, err := Start(client, s.config("relay"))
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte("all of this arrives")
			if _, err := conn.Write(payload); err != nil {
				t.Fatal(err)
			}
			waitFor(t, first, "the command to read")

			before := link.writes.Load()
			if err := conn.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
			if link.atClose == before {
				t.Error("the connection was dropped without closing the channel first")
			}
			got := waitFor(t, stdin, "the command's stdin to end")
			if got.err != nil || !bytes.Equal(got.body, payload) {
				t.Errorf("the command read %q, %v; want %q and EOF", got.body, got.err, payload)
			}
		})
	}
}
