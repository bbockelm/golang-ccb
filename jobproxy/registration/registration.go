// Package registration is what a job wrapper uses to give its job the job
// proxy of docs/JOB_PROXY.md: it registers a per-job secret with the broker on
// the same host, holds the registration for as long as the job runs,
// registers again if the connection drops, and builds the job's proxy
// environment.
//
// The registration connection is close-on-exec, as every socket Go opens is.
// The job must not be given it any other way: whoever holds it keeps the
// secret valid.
package registration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client/sharedport"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
	"github.com/htcondor/golang-htcondor/config"
)

// Command is CCB_JOB_PROXY_REGISTER, the CEDAR command a wrapper registers
// with. It is in HTCondor's retired PW_BASE block (70000, commented out in
// condor_commands.h, as is PW_SETPASS at 70001), which htc-ccb's own commands
// occupy; no HTCondor command uses it.
const Command = 70001

// Attributes of the command's ads.
const (
	AttrSecret      = "JobProxySecret"
	AttrGlobalJobID = "GlobalJobId"
	AttrPort        = "JobProxyPort"
)

// Config says where and how to register.
type Config struct {
	// Broker is the local broker's address: a sinful or host:port, with
	// ?sock= for a broker behind condor_shared_port.
	Broker string
	// GlobalJobID, if set, tells the broker, and through it the exit, which
	// job the secret is for.
	GlobalJobID string
	// Secret is the secret to register, 64 lower-case hex digits. Empty
	// makes a random one.
	Secret string
	// ProxyHost is the host the environment names the proxy by. Empty is
	// "127.0.0.1".
	ProxyHost string
	// FSDir is the directory FS authentication puts its marker in; it must be
	// the broker's (FSDir). Empty reads it from this host's HTCondor
	// configuration, as the broker does. It is ignored when Security names
	// FSLocalDir.
	FSDir string
	// Security authenticates to the broker. Nil is FS alone, which is what
	// the broker accepts.
	Security *security.SecurityConfig
	// Timeout bounds one registration. Zero is 20 seconds.
	Timeout time.Duration
	// RetryInitial and RetryMax bound the pause between attempts to register
	// again after the connection drops. Zero is 1 and 30 seconds.
	RetryInitial, RetryMax time.Duration
	Logger                 *slog.Logger
}

// Registration is a held registration.
type Registration struct {
	cfg    Config
	secret string
	port   int

	mu     sync.Mutex
	conn   net.Conn
	held   bool
	closed bool

	cancel context.CancelFunc
	done   chan struct{}
}

// Register registers a secret with the broker, and keeps it registered, in
// the background, until Close. It returns once the first registration has
// succeeded.
func Register(ctx context.Context, cfg Config) (*Registration, error) {
	if cfg.Broker == "" {
		return nil, errors.New("registration: no broker address")
	}
	if cfg.Secret == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		cfg.Secret = hex.EncodeToString(b)
	}
	if len(cfg.Secret) != 64 || strings.Trim(cfg.Secret, "0123456789abcdef") != "" {
		return nil, errors.New("registration: the secret must be 64 lower-case hexadecimal digits")
	}
	if cfg.ProxyHost == "" {
		cfg.ProxyHost = "127.0.0.1"
	}
	if cfg.FSDir == "" && (cfg.Security == nil || cfg.Security.FSLocalDir == "") {
		dir, err := hostFSDir()
		if err != nil {
			return nil, err
		}
		cfg.FSDir = dir
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 20 * time.Second
	}
	if cfg.RetryInitial <= 0 {
		cfg.RetryInitial = time.Second
	}
	if cfg.RetryMax <= 0 {
		cfg.RetryMax = 30 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	r := &Registration{cfg: cfg, secret: cfg.Secret, done: make(chan struct{})}
	conn, port, err := r.register(ctx)
	if err != nil {
		return nil, err
	}
	r.port, r.conn, r.held = port, conn, true
	hctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go r.hold(hctx, conn)
	return r, nil
}

// Secret is the registered secret.
func (r *Registration) Secret() string { return r.secret }

// Port is the proxy's port, as the broker said when the secret was first
// registered.
func (r *Registration) Port() int { return r.port }

// Held reports whether the broker holds the registration now, as far as this
// side knows: false from a dropped connection until it is registered again.
func (r *Registration) Held() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.held
}

// Env is the job's proxy environment: ALL_PROXY for SOCKS5 with names
// resolved by the proxy, http_proxy and https_proxy for HTTP CONNECT, and
// their upper-case forms.
func (r *Registration) Env() []string {
	hostPort := net.JoinHostPort(r.cfg.ProxyHost, strconv.Itoa(r.port))
	socks := "socks5h://job:" + r.secret + "@" + hostPort
	httpURL := "http://job:" + r.secret + "@" + hostPort
	return []string{
		"ALL_PROXY=" + socks, "all_proxy=" + socks,
		"http_proxy=" + httpURL, "HTTP_PROXY=" + httpURL,
		"https_proxy=" + httpURL, "HTTPS_PROXY=" + httpURL,
	}
}

// Close revokes the secret: it closes the registration and stops registering
// again.
func (r *Registration) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	conn := r.conn
	r.mu.Unlock()
	r.cancel()
	if conn != nil {
		_ = conn.Close()
	}
	<-r.done
	return nil
}

// hold waits for the connection to end, and registers again until Close.
func (r *Registration) hold(ctx context.Context, conn net.Conn) {
	defer close(r.done)
	wait := r.cfg.RetryInitial
	for {
		// The broker sends nothing; a read returns when the connection ends.
		_, _ = conn.Read(make([]byte, 1))
		_ = conn.Close()
		r.mu.Lock()
		r.held = false
		r.mu.Unlock()
		for {
			if ctx.Err() != nil {
				return
			}
			c, _, err := r.register(ctx)
			if err == nil {
				r.mu.Lock()
				if r.closed {
					r.mu.Unlock()
					_ = c.Close()
					return
				}
				r.conn, r.held, conn = c, true, c
				r.mu.Unlock()
				r.cfg.Logger.Info("job proxy secret registered again", "broker", r.cfg.Broker)
				wait = r.cfg.RetryInitial
				break
			}
			r.cfg.Logger.Warn("registering the job proxy secret again failed", "broker", r.cfg.Broker, "error", err, "retry_in", wait)
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return
			}
			wait = min(2*wait, r.cfg.RetryMax)
		}
	}
}

// register makes one registration and returns its connection and the
// proxy's port.
func (r *Registration) register(ctx context.Context) (net.Conn, int, error) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	s, err := dial(ctx, r.cfg.Broker, r.cfg.Timeout)
	if err != nil {
		return nil, 0, fmt.Errorf("registration: connecting to %s: %w", r.cfg.Broker, err)
	}
	conn := s.GetConnection()
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	if dl, has := ctx.Deadline(); has {
		_ = conn.SetDeadline(dl)
	}
	sec := r.cfg.Security
	if sec == nil {
		sec = FSSecurity()
	}
	cfg := *sec
	cfg.Command = Command
	if cfg.FSLocalDir == "" {
		cfg.FSLocalDir = r.cfg.FSDir
	}
	// A fresh cache: the broker takes only a registration it authenticated
	// itself, never a resumed session.
	cfg.SessionCache = security.NewSessionCache()
	if _, err := security.NewAuthenticator(&cfg, s).ClientHandshake(ctx); err != nil {
		return nil, 0, fmt.Errorf("registration: authenticating to %s: %w", r.cfg.Broker, err)
	}
	ad := map[string]any{AttrSecret: r.secret}
	if r.cfg.GlobalJobID != "" {
		ad[AttrGlobalJobID] = r.cfg.GlobalJobID
	}
	if err := ccb.WriteControlAd(ctx, s, ccb.NewAd(ad)); err != nil {
		return nil, 0, fmt.Errorf("registration: sending: %w", err)
	}
	reply, err := ccb.ReadControlAd(ctx, s)
	if err != nil {
		return nil, 0, fmt.Errorf("registration: reading the reply: %w", err)
	}
	if res, _ := ccb.AdBool(reply, ccb.AttrResult); !res {
		return nil, 0, fmt.Errorf("registration: the broker refused: %s", ccb.AdString(reply, ccb.AttrErrorString))
	}
	port, _ := ccb.AdInt(reply, AttrPort)
	if port <= 0 || port > 65535 {
		return nil, 0, fmt.Errorf("registration: the broker named no proxy port")
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, int(port), nil
}

// FSDir is the directory FS authentication to the job proxy's broker puts its
// marker in, from a host's HTCondor configuration (get): CCB_JOB_PROXY_FS_DIR,
// else FS_LOCAL_DIR, else $(LOCAL_DIR)/job_proxy_fs; "" when none is set. The
// broker and a wrapper that leaves Config.FSDir empty both use it, so they
// agree. It must be a directory the wrapper sees as the broker does: not
// under one that MOUNT_UNDER_SCRATCH gives the job a copy of its own.
func FSDir(get func(string) (string, bool)) string {
	for _, k := range []string{"CCB_JOB_PROXY_FS_DIR", "FS_LOCAL_DIR"} {
		if v, ok := get(k); ok && strings.TrimSpace(v) != "" {
			return filepath.Clean(strings.TrimSpace(v))
		}
	}
	if v, ok := get("LOCAL_DIR"); ok && strings.TrimSpace(v) != "" {
		return filepath.Join(strings.TrimSpace(v), "job_proxy_fs")
	}
	return ""
}

// hostFSDir is FSDir from this host's HTCondor configuration, read as the
// broker's subsystem reads it.
func hostFSDir() (string, error) {
	cfg, err := config.NewWithOptions(config.ConfigOptions{Subsystem: "CCB"})
	if err != nil {
		return "", fmt.Errorf("registration: reading the HTCondor configuration for the FS directory (or set Config.FSDir): %w", err)
	}
	dir := FSDir(cfg.Get)
	if dir == "" {
		return "", errors.New("registration: no FS directory: set Config.FSDir, or CCB_JOB_PROXY_FS_DIR, FS_LOCAL_DIR or LOCAL_DIR in the HTCondor configuration")
	}
	return dir, nil
}

// FSSecurity is the client security the broker accepts for a registration:
// FS, which proves the local account.
func FSSecurity() *security.SecurityConfig {
	return &security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: security.SecurityRequired,
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityOptional,
	}
}

// dial reaches the broker as cedar reaches any HTCondor address.
func dial(ctx context.Context, broker string, timeout time.Duration) (*stream.Stream, error) {
	return sharedport.NewSharedPortClient("job-wrapper").ConnectToHTCondorAddress(ctx, strings.Trim(broker, "<>"), timeout)
}
