//go:build unix

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/htcondor/cedar/security"
)

const trustDomain = "load.test.example"

// clientVersion is the HTCondor version the simulated daemons and access
// points report.
const clientVersion = "$CondorVersion: 26.2.1 2026-11-27 BuildID: load $"

// credentials are a signing key the broker trusts, tokens signed with it,
// and tokens signed with a key it does not.
type credentials struct {
	keyDir        string
	good, bad     string
	clientVersion string
}

func newCredentials(dir string) (*credentials, error) {
	c := &credentials{keyDir: filepath.Join(dir, "keys"), clientVersion: clientVersion}
	badDir := filepath.Join(dir, "other-keys")
	now := time.Now()
	for _, k := range []struct {
		dir string
		out *string
	}{{c.keyDir, &c.good}, {badDir, &c.bad}} {
		if err := os.MkdirAll(k.dir, 0o700); err != nil {
			return nil, err
		}
		if err := security.GenerateSigningKey(filepath.Join(k.dir, "POOL")); err != nil {
			return nil, err
		}
		tok, err := security.GenerateJWT(k.dir, "POOL", "glidein@"+trustDomain, trustDomain,
			now.Unix(), now.Add(7*24*time.Hour).Unix(), nil)
		if err != nil {
			return nil, err
		}
		*k.out = tok
	}
	return c, nil
}

// client returns the security configuration of one simulated daemon, with a
// session cache of its own: daemons on different hosts share no sessions.
func (c *credentials) client(token string) *security.SecurityConfig {
	return &security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthIDTokens},
		Authentication: security.SecurityRequired,
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityRequired,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		TrustDomain:    trustDomain,
		IssuerKeys:     []string{"POOL"},
		Token:          token,
		SessionCache:   security.NewSessionCache(),
		RemoteVersion:  c.clientVersion,
	}
}

// broker is an htc-ccb process the generator starts, restarts and measures.
type broker struct {
	bin, dir, addr string
	env            []string
	cmd            *exec.Cmd
	exited         chan struct{}
	started        time.Time
}

// baseConfig is the security, state and audit configuration of an outside
// broker that requires tokens to register and lets anyone request, as the
// OSPool's do. Loopback sources are limited like any other, since all of the
// generator's are loopback.
func baseConfig(dir string, creds *credentials) map[string]string {
	return map[string]string{
		"LOG": dir, "LOCK": dir, "RUN": dir, "SPOOL": dir,
		"MAX_CCB_LOG":                        "0",
		"TRUST_DOMAIN":                       trustDomain,
		"SEC_PASSWORD_DIRECTORY":             creds.keyDir,
		"SEC_TOKEN_POOL_SIGNING_KEY_FILE":    filepath.Join(creds.keyDir, "POOL"),
		"SEC_DEFAULT_AUTHENTICATION_METHODS": "TOKEN",
		"SEC_DEFAULT_AUTHENTICATION":         "REQUIRED",
		"SEC_READ_AUTHENTICATION":            "OPTIONAL",
		"SEC_DEFAULT_INTEGRITY":              "REQUIRED",
		"SEC_READ_INTEGRITY":                 "OPTIONAL",
		"SEC_DEFAULT_ENCRYPTION":             "OPTIONAL",
		"ALLOW_DAEMON":                       "*",
		"DENY_DAEMON":                        "anonymous@*, unauthenticated@*",
		"ALLOW_READ":                         "*",
		"CCB_SESSION_CACHE_FILE":             filepath.Join(dir, "sessions.db"),
		"CCB_RECONNECT_ALLOWED_FROM_ANY_IP":  "true",
		"CCB_AUDIT_LOG":                      filepath.Join(dir, "CcbAuditLog"),
		"CCB_AUDIT_REGISTRATIONS":            "true",
		"CCB_AUDIT_REQUESTS":                 "true",
		"CCB_LIMIT_ASN_DOWNLOAD":             "false",
		"CCB_LIMIT_LOOPBACK":                 "true",
	}
}

func newBroker(bin, dir string, creds *credentials, extra map[string]string, env []string) (*broker, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	cfg := baseConfig(dir, creds)
	for k, v := range extra {
		cfg[k] = v
	}
	var b strings.Builder
	for k, v := range cfg {
		fmt.Fprintf(&b, "%s = %s\n", k, v)
	}
	path := filepath.Join(dir, "condor_config")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return nil, err
	}
	addr, err := freePort()
	if err != nil {
		return nil, err
	}
	return &broker{bin: bin, dir: dir, addr: addr, env: append(append(os.Environ(), "CONDOR_CONFIG="+path), env...)}, nil
}

// freePort returns a loopback address with a port no one is listening on, for
// the broker to listen on. A child forked while the socket that found it is
// open would hold the socket until it runs its program, still listening, and
// start would take that for the broker. So no process is forked meanwhile.
func freePort() (string, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	return addr, ln.Close()
}

// start runs the broker and returns once it accepts connections.
func (b *broker) start(ctx context.Context) error {
	out, err := os.OpenFile(filepath.Join(b.dir, "stderr"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	cmd := exec.Command(b.bin, "-listen", b.addr, "-public", b.addr)
	cmd.Env, cmd.Stdout, cmd.Stderr = b.env, out, out
	if err := cmd.Start(); err != nil {
		return err
	}
	b.cmd, b.exited, b.started = cmd, make(chan struct{}), time.Now()
	go func(done chan struct{}) { _ = cmd.Wait(); close(done) }(b.exited)

	for {
		c, err := net.DialTimeout("tcp4", b.addr, time.Second)
		if err == nil {
			return c.Close()
		}
		select {
		case <-b.exited:
			return fmt.Errorf("the broker exited while starting; see %s", b.dir)
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// stop ends the broker with sig and waits for it to exit.
func (b *broker) stop(sig syscall.Signal) error {
	if b.cmd == nil {
		return nil
	}
	_ = b.cmd.Process.Signal(sig)
	select {
	case <-b.exited:
		return nil
	case <-time.After(2 * time.Minute):
		_ = b.cmd.Process.Kill()
		<-b.exited
		return errors.New("the broker did not exit within 2 minutes of the signal")
	}
}

func (b *broker) running() bool {
	select {
	case <-b.exited:
		return false
	default:
		return true
	}
}

// usage is what the broker process holds. It reads /proc, and is zero
// elsewhere.
type usage struct {
	rss int64         // bytes
	cpu time.Duration // since it started
	fds int
}

func (b *broker) usage() usage {
	var u usage
	proc := "/proc/" + strconv.Itoa(b.cmd.Process.Pid)
	if s, err := os.ReadFile(proc + "/status"); err == nil {
		for line := range strings.Lines(string(s)) {
			if f := strings.Fields(line); len(f) >= 2 && f[0] == "VmRSS:" {
				kb, _ := strconv.ParseInt(f[1], 10, 64)
				u.rss = kb << 10
			}
		}
	}
	if s, err := os.ReadFile(proc + "/stat"); err == nil {
		// The fields after the command name, which is in parentheses.
		_, rest, _ := strings.Cut(string(s), ") ")
		if f := strings.Fields(rest); len(f) > 12 {
			ut, _ := strconv.ParseInt(f[11], 10, 64)
			st, _ := strconv.ParseInt(f[12], 10, 64)
			u.cpu = time.Duration(ut+st) * (time.Second / 100) // USER_HZ
		}
	}
	if d, err := os.Open(proc + "/fd"); err == nil {
		names, _ := d.Readdirnames(-1)
		u.fds = len(names)
		_ = d.Close()
	}
	return u
}
