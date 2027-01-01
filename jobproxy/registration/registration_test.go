package registration

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	"golang.org/x/sys/unix"
)

// broker is a stand-in for the broker's side of the command: it takes a
// registration authenticated by FS, answers with a port, and holds the
// secret until the connection closes.
type broker struct {
	dir  string // FS_LOCAL_DIR
	mu   sync.Mutex
	held map[string]string // secret -> account
	seen chan string       // each secret registered
	gone chan string       // each secret released
}

func (b *broker) handle(ctx context.Context, c *cedarserver.Conn) error {
	if c.Negotiation == nil || c.Negotiation.NegotiatedAuth != security.AuthFS {
		return ccb.WriteControlAd(ctx, c.Stream, ccb.NewAd(map[string]any{ccb.AttrResult: false, ccb.AttrErrorString: "not FS"}))
	}
	ad, err := ccb.ReadControlAd(ctx, c.Stream)
	if err != nil {
		return err
	}
	secret := ccb.AdString(ad, AttrSecret)
	if err := ccb.WriteControlAd(ctx, c.Stream, ccb.NewAd(map[string]any{ccb.AttrResult: true, AttrPort: 4242})); err != nil {
		return err
	}
	b.mu.Lock()
	b.held[secret] = c.Negotiation.AuthenticatedUser
	b.mu.Unlock()
	b.seen <- secret
	conn := c.Stream.GetConnection()
	_ = conn.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_, _ = conn.Read(make([]byte, 1))
	b.mu.Lock()
	delete(b.held, secret)
	b.mu.Unlock()
	b.gone <- secret
	return nil
}

// serve runs a broker on a copy of ln until the returned stop is called.
func (b *broker) serve(t *testing.T, ln *net.TCPListener) (stop func()) {
	t.Helper()
	f, err := ln.File()
	if err != nil {
		t.Fatal(err)
	}
	dup, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if b.dir == "" {
		b.dir = t.TempDir()
	}
	srv := cedarserver.New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: security.SecurityRequired,
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityOptional,
		FSLocalDir:     b.dir,
	})
	srv.Handle(Command, b.handle)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx, dup) }()
	var once sync.Once
	stop = func() { once.Do(func() { cancel(); _ = dup.Close(); <-done }) }
	t.Cleanup(stop)
	return stop
}

func newBroker() *broker {
	return &broker{held: map[string]string{}, seen: make(chan string, 16), gone: make(chan string, 16)}
}

func listen(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func waitFor(t *testing.T, what string, ch <-chan string) string {
	t.Helper()
	select {
	case s := <-ch:
		return s
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return ""
	}
}

func TestRegisterHoldAndRegisterAgain(t *testing.T) {
	ln := listen(t)
	b := newBroker()
	stop := b.serve(t, ln)
	r, err := Register(t.Context(), Config{Broker: ln.Addr().String(), FSDir: b.dir, GlobalJobID: "submit#1.0#1",
		RetryInitial: 10 * time.Millisecond, RetryMax: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if got := waitFor(t, "the registration", b.seen); got != r.Secret() {
		t.Fatalf("the broker saw %q, want %q", got, r.Secret())
	}
	if len(r.Secret()) != 64 || strings.Trim(r.Secret(), "0123456789abcdef") != "" {
		t.Errorf("secret %q is not 64 lower-case hex digits", r.Secret())
	}
	if r.Port() != 4242 || !r.Held() {
		t.Errorf("port %d held %v, want 4242 true", r.Port(), r.Held())
	}

	// The broker restarts: the wrapper registers the same secret again.
	stop()
	b2 := newBroker()
	b2.dir = b.dir // the same host's FS_LOCAL_DIR
	b2.serve(t, ln)
	if got := waitFor(t, "the registration after a restart", b2.seen); got != r.Secret() {
		t.Fatalf("registered again with %q, want %q", got, r.Secret())
	}

	// Close revokes it.
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if got := waitFor(t, "the release", b2.gone); got != r.Secret() {
		t.Fatalf("released %q, want %q", got, r.Secret())
	}
}

// The job must not inherit the registration: whoever holds it keeps the
// secret valid.
// With no Config.FSDir, the wrapper reads the directory from the host's
// HTCondor configuration, as the broker does.
func TestRegistrationIsCloseOnExec(t *testing.T) {
	ln := listen(t)
	b := newBroker()
	b.serve(t, ln)
	conf := filepath.Join(t.TempDir(), "condor_config")
	if err := os.WriteFile(conf, []byte("CCB_JOB_PROXY_FS_DIR = "+b.dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONDOR_CONFIG", conf)
	r, err := Register(t.Context(), Config{Broker: ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.mu.Lock()
	sc, ok := r.conn.(syscall.Conn)
	r.mu.Unlock()
	if !ok {
		t.Fatalf("the registration is a %T", r.conn)
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var flags int
	var ferr error
	if err := raw.Control(func(fd uintptr) { flags, ferr = unix.FcntlInt(fd, unix.F_GETFD, 0) }); err != nil {
		t.Fatal(err)
	}
	if ferr != nil {
		t.Fatal(ferr)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Error("the registration's descriptor is not close-on-exec")
	}
}

func TestEnv(t *testing.T) {
	secret := strings.Repeat("ab", 32)
	r := &Registration{cfg: Config{ProxyHost: "127.0.0.1"}, secret: secret, port: 3128}
	want := map[string]string{
		"ALL_PROXY":   "socks5h://job:" + secret + "@127.0.0.1:3128",
		"all_proxy":   "socks5h://job:" + secret + "@127.0.0.1:3128",
		"http_proxy":  "http://job:" + secret + "@127.0.0.1:3128",
		"HTTP_PROXY":  "http://job:" + secret + "@127.0.0.1:3128",
		"https_proxy": "http://job:" + secret + "@127.0.0.1:3128",
		"HTTPS_PROXY": "http://job:" + secret + "@127.0.0.1:3128",
	}
	env := r.Env()
	if len(env) != len(want) {
		t.Fatalf("Env() = %q", env)
	}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if want[k] != v {
			t.Errorf("%s = %q, want %q", k, v, want[k])
		}
	}
}

func TestRefused(t *testing.T) {
	ln := listen(t)
	dir := t.TempDir()
	srv := cedarserver.New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: security.SecurityRequired,
		FSLocalDir:     dir,
	})
	srv.Handle(Command, func(ctx context.Context, c *cedarserver.Conn) error {
		_, _ = ccb.ReadControlAd(ctx, c.Stream)
		return ccb.WriteControlAd(ctx, c.Stream, ccb.NewAd(map[string]any{ccb.AttrResult: false, ccb.AttrErrorString: "no"}))
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()
	if _, err := Register(t.Context(), Config{Broker: ln.Addr().String(), FSDir: dir}); err == nil || !strings.Contains(err.Error(), "refused: no") {
		t.Errorf("Register = %v, want the broker's refusal", err)
	}
	if _, err := Register(t.Context(), Config{Broker: ln.Addr().String(), FSDir: dir, Secret: "short"}); err == nil || !strings.Contains(err.Error(), "64 lower-case") {
		t.Errorf("Register with a malformed secret = %v", err)
	}
}

func TestFSDir(t *testing.T) {
	for _, tc := range []struct {
		knobs map[string]string
		want  string
	}{
		{map[string]string{}, ""},
		{map[string]string{"LOCAL_DIR": "/var/lib/condor"}, "/var/lib/condor/job_proxy_fs"},
		{map[string]string{"LOCAL_DIR": "/var/lib/condor", "FS_LOCAL_DIR": "/dev/shm/"}, "/dev/shm"},
		{map[string]string{"LOCAL_DIR": "/x", "FS_LOCAL_DIR": "/y", "CCB_JOB_PROXY_FS_DIR": " /z "}, "/z"},
	} {
		get := func(k string) (string, bool) { v, ok := tc.knobs[k]; return v, ok }
		if got := FSDir(get); got != tc.want {
			t.Errorf("FSDir(%v) = %q, want %q", tc.knobs, got, tc.want)
		}
	}
}
