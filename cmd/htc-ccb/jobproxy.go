package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"
	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/bbockelm/golang-ccb/jobproxy"
	"github.com/bbockelm/golang-ccb/jobproxy/registration"
)

// jobProxyChildCommand is the first argument that runs this binary as the
// job proxy's child (docs/JOB_PROXY.md).
const jobProxyChildCommand = "job-proxy-child"

// runJobProxyChild is the child: it serves the listener and socket pair the
// broker passed on descriptors 3 and 4, confined, until it has been idle.
// It reads no configuration and holds no credentials.
func runJobProxyChild(args []string) error {
	fs := flag.NewFlagSet(jobProxyChildCommand, flag.ContinueOnError)
	uid := fs.Int("uid", -1, "user id to run as; -1 keeps the process's own")
	gid := fs.Int("gid", -1, "group id to run as; -1 keeps the process's own")
	idle := fs.Duration("idle", jobproxy.DefaultIdleTimeout, "exit after this long with no connection")
	handshake := fs.Duration("handshake", jobproxy.DefaultHandshakeTimeout, "how long a client has for its handshake")
	require := fs.Bool("require-confinement", true, "refuse to serve without the seccomp allowlist (Linux) or Seatbelt (macOS)")
	perJob := fs.Int("per-job", jobproxy.DefaultMaxAuthenticatedPerSecret, "connections of one secret in their handshakes kept when the child is full")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	return jobproxy.RunChildProcess(ctx, jobproxy.ChildOptions{
		UID: *uid, GID: *gid, RequireConfinement: *require,
		IdleTimeout: *idle, HandshakeTimeout: *handshake, MaxAuthenticatedPerSecret: *perJob, Logger: log,
	})
}

// jobProxySocket is the proxy's listener, bound before privileges are
// dropped.
type jobProxySocket struct {
	ln  *net.TCPListener
	err error
}

func (j *jobProxySocket) close() {
	if j != nil && j.ln != nil {
		_ = j.ln.Close()
	}
}

// bindJobProxyEarly binds CCB_JOB_PROXY_PORT on 127.0.0.1. Nothing is
// accepted on it here; the child accepts.
func bindJobProxyEarly(cfg *config.Config, carrierCheck bool, finishLogin string) *jobProxySocket {
	j := &jobProxySocket{}
	v, ok := cfg.Get("CCB_JOB_PROXY_PORT")
	if carrierCheck || finishLogin != "" || !ok || strings.TrimSpace(v) == "" {
		return j
	}
	port, err := strconv.ParseUint(strings.TrimSpace(v), 10, 16)
	if err != nil {
		j.err = fmt.Errorf("CCB_JOB_PROXY_PORT: %q is not a port", v)
		return j
	}
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		j.err = fmt.Errorf("CCB_JOB_PROXY_PORT: %w", err)
		return j
	}
	j.ln = l
	return j
}

// configureJobProxy reads the inside broker's job proxy knobs, or returns
// nil when CCB_JOB_PROXY_PORT is not set.
func configureJobProxy(cfg *config.Config, sock *jobProxySocket, log *logging.Logger, slogger *slog.Logger) (*ccbserver.JobProxyConfig, error) {
	if sock.err != nil {
		return nil, sock.err
	}
	if sock.ln == nil {
		return nil, nil
	}
	if slogger == nil {
		slogger = slog.Default()
	}
	may, who, err := jobProxyAccounts(cfg)
	if err != nil {
		return nil, err
	}
	if who == "" {
		log.Warn(logging.DestinationGeneral, "the job proxy is on and no account may register with it: "+
			"set SLOT<N>_USER, DEDICATED_EXECUTE_ACCOUNT_REGEXP or CCB_JOB_PROXY_USERS")
	}
	fsDir, err := jobProxyFSDir(cfg, log)
	if err != nil {
		return nil, err
	}
	jc := &ccbserver.JobProxyConfig{
		FSDir:                      fsDir,
		Listener:                   sock.ln,
		MayRegister:                may,
		HandshakeTimeout:           configSeconds(cfg, "CCB_JOB_PROXY_HANDSHAKE_TIMEOUT"),
		MaxStreamsPerJob:           configInt(cfg, "CCB_JOB_PROXY_MAX_STREAMS_PER_JOB", 0),
		MaxStreams:                 configInt(cfg, "CCB_JOB_PROXY_MAX_STREAMS", 0),
		MaxRegistrationsPerAccount: configInt(cfg, "CCB_JOB_PROXY_MAX_REGISTRATIONS_PER_ACCOUNT", 0),
		SkipOwnerCheck:             configBool(cfg, "CCB_JOB_PROXY_SKIP_OWNER_CHECK", false),
		MaxRegistrations:           configInt(cfg, "CCB_JOB_PROXY_MAX_REGISTRATIONS", 0),
		NextHop:                    configString(cfg, "CCB_JOB_PROXY_NEXT_HOP", ""),
		TunnelIdleTimeout:          configSeconds(cfg, "CCB_JOB_PROXY_TUNNEL_IDLE_TIMEOUT"),
	}
	for _, k := range []struct {
		name string
		to   *ccbserver.Rate
	}{
		{"CCB_JOB_PROXY_BANDWIDTH_PER_JOB", &jc.BandwidthPerJob},
		{"CCB_JOB_PROXY_BANDWIDTH_TOTAL", &jc.BandwidthTotal},
	} {
		if v, ok := cfg.Get(k.name); ok && strings.TrimSpace(v) != "" {
			r, err := ccbserver.ParseBandwidth(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k.name, err)
			}
			*k.to = r
		}
	}
	jc.AuthFailures = ccbserver.Rate{PerSecond: 5, Burst: configInt(cfg, "CCB_JOB_PROXY_AUTH_FAILURE_BURST", 20)}
	if v, ok := cfg.Get("CCB_JOB_PROXY_AUTH_FAILURE_RATE"); ok && strings.TrimSpace(v) != "" {
		r, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || r <= 0 {
			return nil, fmt.Errorf("CCB_JOB_PROXY_AUTH_FAILURE_RATE: %q is not a positive number", v)
		}
		jc.AuthFailures.PerSecond = r
	}
	if jc.AuthFailures.Burst <= 0 {
		return nil, errors.New("CCB_JOB_PROXY_AUTH_FAILURE_BURST must be a positive number")
	}
	idle := configSeconds(cfg, "CCB_JOB_PROXY_IDLE_TIMEOUT")
	if idle <= 0 {
		idle = jobproxy.DefaultIdleTimeout
	}
	handshake := jc.HandshakeTimeout
	if handshake <= 0 {
		handshake = jobproxy.DefaultHandshakeTimeout
	}
	perJob := jc.MaxStreamsPerJob
	if perJob <= 0 {
		perJob = jobproxy.DefaultMaxAuthenticatedPerSecret
	}
	uid, gid, err := jobProxyChildIdentity(cfg)
	if err != nil {
		return nil, err
	}
	require := configBool(cfg, "CCB_JOB_PROXY_REQUIRE_CONFINEMENT", true)
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("the job proxy's child: %w", err)
	}
	args := []string{jobProxyChildCommand,
		"-uid", strconv.Itoa(uid), "-gid", strconv.Itoa(gid),
		"-idle", idle.String(), "-handshake", handshake.String(),
		"-per-job", strconv.Itoa(perJob),
		"-require-confinement=" + strconv.FormatBool(require)}
	jc.Spawn = jobproxy.ExecSpawner(self, args, []string{}, slogger.With("for", "job proxy"))
	log.Info(logging.DestinationGeneral, "job proxy configured", "listen", sock.ln.Addr().String(),
		"accounts", who, "child_uid", uid, "child_gid", gid, "require_confinement", require,
		"next_hop", jc.NextHop)
	return jc, nil
}

// jobProxyFSDir is the directory FS authentication of a registration uses
// (registration.FSDir), made if missing (prepareFSDir). Every slot account's
// wrapper makes its marker in it, so, like /tmp, it is world-writable with
// the sticky bit.
func jobProxyFSDir(cfg *config.Config, log *logging.Logger) (string, error) {
	dir := registration.FSDir(cfg.Get)
	if dir == "" {
		return "", errors.New("the job proxy needs a directory for FS authentication: set CCB_JOB_PROXY_FS_DIR, FS_LOCAL_DIR or LOCAL_DIR")
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("CCB_JOB_PROXY_FS_DIR: %q is not an absolute path", dir)
	}
	if err := prepareFSDir(dir, brokerUID()); err != nil {
		return "", fmt.Errorf("CCB_JOB_PROXY_FS_DIR: %w", err)
	}
	for _, m := range strings.FieldsFunc(configString(cfg, "MOUNT_UNDER_SCRATCH", ""), func(r rune) bool { return r == ',' || r == ' ' }) {
		m = filepath.Clean(m)
		if dir == m || strings.HasPrefix(dir, m+string(filepath.Separator)) {
			log.Warn(logging.DestinationGeneral, "the job proxy's FS directory "+dir+
				" is under MOUNT_UNDER_SCRATCH entry "+m+": a wrapper in the job's mount namespace cannot register; set CCB_JOB_PROXY_FS_DIR")
		}
	}
	return dir, nil
}

// jobProxyChildIdentity is who the child runs as: CCB_JOB_PROXY_USER, or
// nobody when the broker's real or effective user is root, or the broker's
// effective user. -1 keeps the
// process's ids, when they are all one unprivileged user already.
func jobProxyChildIdentity(cfg *config.Config) (int, int, error) {
	if name := configString(cfg, "CCB_JOB_PROXY_USER", ""); name != "" {
		return lookUpIDs(name)
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return lookUpIDs("nobody")
	}
	if os.Getuid() == os.Geteuid() && os.Getgid() == os.Getegid() {
		return -1, -1, nil
	}
	return os.Geteuid(), os.Getegid(), nil
}

func lookUpIDs(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, fmt.Errorf("CCB_JOB_PROXY_USER: %w", err)
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return 0, 0, fmt.Errorf("CCB_JOB_PROXY_USER: %s has no numeric ids", name)
	}
	if uid == 0 {
		return 0, 0, errors.New("CCB_JOB_PROXY_USER may not be root")
	}
	return uid, gid, nil
}

// slotUserKey matches SLOT<N>_USER.
var slotUserKey = regexp.MustCompile(`(?i)^SLOT[0-9]+_USER$`)

// jobProxyAccounts is who may register a secret. CCB_JOB_PROXY_USERS, if
// set, lists them, "*" being every account but root. Otherwise they are the
// accounts jobs run as on this host without their owners' identities: those
// SLOT<N>_USER names and DEDICATED_EXECUTE_ACCOUNT_REGEXP matches. who
// describes them, and is empty when there are none.
func jobProxyAccounts(cfg *config.Config) (may func(string) bool, who string, err error) {
	if v, ok := cfg.Get("CCB_JOB_PROXY_USERS"); ok && strings.TrimSpace(v) != "" {
		names := ccb.SplitBrokerList(v)
		set := map[string]bool{}
		for _, n := range names {
			if n == "*" {
				return func(a string) bool { return a != "root" }, "every account but root", nil
			}
			set[n] = true
		}
		return func(a string) bool { return a != "root" && set[a] }, strings.Join(names, ", "), nil
	}
	set := map[string]bool{}
	var parts []string
	for _, k := range cfg.Keys() {
		if !slotUserKey.MatchString(k) {
			continue
		}
		if v, ok := cfg.Get(k); ok && strings.TrimSpace(v) != "" && strings.TrimSpace(v) != "root" {
			set[strings.TrimSpace(v)] = true
			parts = append(parts, strings.TrimSpace(v))
		}
	}
	var re *regexp.Regexp
	if v := configString(cfg, "DEDICATED_EXECUTE_ACCOUNT_REGEXP", ""); v != "" {
		if re, err = regexp.Compile(`^(?:` + v + `)$`); err != nil {
			return nil, "", fmt.Errorf("DEDICATED_EXECUTE_ACCOUNT_REGEXP: %w", err)
		}
		parts = append(parts, "/"+v+"/")
	}
	return func(a string) bool {
		return a != "root" && (set[a] || re != nil && re.MatchString(a))
	}, strings.Join(parts, ", "), nil
}

// jobSettings are the knobs of what the broker does for jobs: their VPNs
// and their proxies, at either end.
type jobSettings struct {
	exit      vpnExit
	proxy     *ccbserver.JobProxyConfig
	proxyExit jobProxyExit
}

func configureJobs(d *daemon.Daemon, v *vpnSocket, proxySock *jobProxySocket, outboundProxy bool, daemonTargets []string, log *logging.Logger) (jobSettings, error) {
	var j jobSettings
	var err error
	if j.proxyExit, err = configureJobProxyExit(d.Config()); err != nil {
		return j, err
	}
	if j.proxyExit.on && len(j.proxyExit.targets) == 0 {
		log.Warn(logging.DestinationGeneral, "CCB_JOB_PROXY_EXIT is on and CCB_JOB_PROXY_TARGET_ALLOWLIST is not set: "+
			"jobs' proxy connections may reach any destination but loopback, link-local, multicast, cloud metadata and "+
			"this broker's own addresses, and those CCB_VPN_TARGET_DENYLIST and CCB_VPN_BLOCKED_PORTS refuse")
	}
	for _, k := range j.proxyExit.ignored {
		log.Warn(logging.DestinationGeneral, k+" is set, but CCB_JOB_PROXY_EXIT is not true: "+k+" has no effect")
	}
	if j.exit, err = configureVPN(d, v, outboundProxy, j.proxyExit.on, daemonTargets, log); err != nil {
		return j, err
	}
	j.proxy, err = configureJobProxy(d.Config(), proxySock, log, d.Slog())
	return j, err
}

// configureJobProxyExit reads an exit's job proxy knobs. CCB_JOB_PROXY_EXIT
// turns it on; CCB_JOB_PROXY_TARGET_ALLOWLIST, unset, lets jobs reach every
// destination but the classes the exit always refuses. A list that is set
// and names nothing is an error, not that.
func configureJobProxyExit(cfg *config.Config) (jobProxyExit, error) {
	v, listed := cfg.Get("CCB_JOB_PROXY_TARGET_ALLOWLIST")
	listed = listed && strings.TrimSpace(v) != ""
	if !configBool(cfg, "CCB_JOB_PROXY_EXIT", false) {
		if listed {
			return jobProxyExit{}, errors.New("CCB_JOB_PROXY_TARGET_ALLOWLIST is set and CCB_JOB_PROXY_EXIT is not true: set CCB_JOB_PROXY_EXIT = true to carry job proxy traffic")
		}
		var x jobProxyExit
		for _, k := range []string{"CCB_JOB_PROXY_WILDCARD_PRIVATE", "CCB_JOB_PROXY_MAX_STREAMS_PER_PIPE"} {
			if w, ok := cfg.Get(k); ok && strings.TrimSpace(w) != "" {
				x.ignored = append(x.ignored, k)
			}
		}
		return x, nil
	}
	var allow []ccbserver.JobProxyTarget
	if listed {
		var err error
		if allow, err = ccbserver.ParseJobProxyTargets(v); err != nil {
			return jobProxyExit{}, fmt.Errorf("CCB_JOB_PROXY_TARGET_ALLOWLIST: %w", err)
		}
		if len(allow) == 0 {
			return jobProxyExit{}, fmt.Errorf("CCB_JOB_PROXY_TARGET_ALLOWLIST: %q names no destination: "+
				"list HOST:PORT entries, or leave it unset to let jobs reach every destination the exit does not refuse", v)
		}
	}
	return jobProxyExit{
		on:              true,
		targets:         allow,
		perPipe:         configInt(cfg, "CCB_JOB_PROXY_MAX_STREAMS_PER_PIPE", 1024),
		wildcardPrivate: configBool(cfg, "CCB_JOB_PROXY_WILDCARD_PRIVATE", false),
	}, nil
}

// jobProxyExit is an exit's job proxy knobs.
type jobProxyExit struct {
	on              bool
	targets         []ccbserver.JobProxyTarget
	perPipe         int
	wildcardPrivate bool
	// ignored are the knobs set that have no effect with the exit off.
	ignored []string
}
