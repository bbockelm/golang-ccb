package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/golang-htcondor/authz"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"
	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/bbockelm/golang-ccb/vpn"
)

// defaultVPNDNS resolves jobs' names when CCB_VPN_DNS is not set. Both are
// public resolvers, which every exit can reach under its default policy.
const defaultVPNDNS = "8.8.8.8, 1.1.1.1"

// vpnSocket is the socket jobs' networks are opened on, CCB_VPN_SOCKET. The
// zero value is a broker without one.
type vpnSocket struct {
	path string
	ln   *net.UnixListener
	err  error // why there is no listener though there is a path
	cfg  vpn.Config
}

// bindVPNEarly creates the socket, before privileges are dropped: the usual
// place for it, /run, belongs to root. Nothing is accepted on it yet. It does
// nothing for the modes that run beside a live broker.
func bindVPNEarly(cfg *config.Config, carrierCheck bool, finishLogin string) *vpnSocket {
	v := &vpnSocket{}
	if carrierCheck || finishLogin != "" {
		return v
	}
	if v.path = configString(cfg, "CCB_VPN_SOCKET", ""); v.path != "" {
		v.ln, v.err = listenVPN(v.path)
	}
	return v
}

// listenVPN creates the socket, and the directory it is in if that is missing.
// Every user may connect to it; who may have a session is decided then, by the
// user the kernel says is connecting (CCB_VPN_USERS).
func listenVPN(path string) (*net.UnixListener, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("CCB_VPN_SOCKET must be an absolute path")
	}
	dir := filepath.Dir(path)
	if err := os.Mkdir(dir, 0o755); err == nil {
		err = os.Chmod(dir, 0o755) // whatever the umask
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	l, err := listenSocket(path, 0o666)
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (v *vpnSocket) close() {
	if v.ln != nil {
		_ = v.ln.Close()
	}
}

// configure reads the rest of the CCB_VPN_ knobs. It runs after privileges
// are dropped, so that the broker's own user is the one it now is.
func (v *vpnSocket) configure(cfg *config.Config, log *logging.Logger) error {
	if v.path == "" {
		return nil
	}
	if v.err != nil {
		log.Error(logging.DestinationGeneral, "jobs will have no network: cannot create CCB_VPN_SOCKET",
			"path", v.path, "error", v.err)
		return nil
	}
	resolvers, err := parseResolvers(configString(cfg, "CCB_VPN_DNS", defaultVPNDNS))
	if err != nil {
		return fmt.Errorf("CCB_VPN_DNS: %w", err)
	}
	allow, err := parseVPNUsers(configString(cfg, "CCB_VPN_USERS", ""))
	if err != nil {
		return fmt.Errorf("CCB_VPN_USERS: %w", err)
	}
	v.cfg = vpn.Config{
		Resolvers:          resolvers,
		AllowUID:           allow,
		MaxSessions:        configInt(cfg, "CCB_VPN_MAX_SESSIONS", vpn.DefaultMaxSessions),
		MaxSessionsPerUser: configInt(cfg, "CCB_VPN_MAX_SESSIONS_PER_USER", vpn.DefaultMaxSessionsPerUser),
		MaxFlows:           configInt(cfg, "CCB_VPN_MAX_FLOWS", vpn.DefaultMaxFlows),
		MaxMemory:          int64(configInt(cfg, "CCB_VPN_MAX_MEMORY", vpn.DefaultMaxMemory>>20)) << 20,
	}
	return nil
}

// start serves the socket until ctx ends, and returns a function that waits
// for that.
func (v *vpnSocket) start(ctx context.Context, srv *ccbserver.Server, log *slog.Logger) (wait func(), err error) {
	if v == nil || v.ln == nil {
		return func() {}, nil
	}
	v.cfg.Network, v.cfg.Logger = srv.JobNetwork(), log
	s, err := vpn.New(v.cfg)
	if err != nil {
		return nil, err
	}
	log.Info("serving jobs' networks", "socket", v.path,
		"max_sessions", v.cfg.MaxSessions, "max_flows", v.cfg.MaxFlows)
	mine, _ := os.Lstat(v.path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Serve(ctx, v.ln)
		// Unless another broker has put its own there since. A directory of
		// root's keeps the socket, which the next broker then replaces.
		if st, err := os.Lstat(v.path); err == nil && os.SameFile(st, mine) {
			_ = os.Remove(v.path)
		}
	}()
	return func() { <-done }, nil
}

// parseResolvers reads a list of IPv4 addresses, each with a port or not.
func parseResolvers(v string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, e := range ccb.SplitBrokerList(v) {
		ap, err := netip.ParseAddrPort(e)
		if err != nil {
			a, aerr := netip.ParseAddr(e)
			if aerr != nil {
				return nil, fmt.Errorf("%q is not an IPv4 address", e)
			}
			ap = netip.AddrPortFrom(a, 53)
		}
		if !ap.Addr().Is4() || ap.Port() == 0 {
			return nil, fmt.Errorf("%q is not an IPv4 address", e)
		}
		out = append(out, ap)
	}
	if len(out) == 0 {
		return nil, errors.New("no resolver is named")
	}
	return out, nil
}

// parseVPNUsers reads a list of user names and numeric ids, "*" being every
// user. An empty list is root and the broker's own user.
func parseVPNUsers(v string) (func(uint32) bool, error) {
	allowed := map[uint32]bool{}
	for _, e := range ccb.SplitBrokerList(v) {
		if e == "*" {
			return func(uint32) bool { return true }, nil
		}
		id := e
		if _, err := strconv.ParseUint(e, 10, 32); err != nil {
			u, err := user.Lookup(e)
			if err != nil {
				return nil, err
			}
			id = u.Uid
		}
		n, err := strconv.ParseUint(id, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%q is not a user: %w", e, err)
		}
		allowed[uint32(n)] = true
	}
	if len(allowed) == 0 {
		allowed[0], allowed[uint32(os.Geteuid())] = true, true
	}
	return func(uid uint32) bool { return allowed[uid] }, nil
}

// vpnExit is how a broker dials for jobs: ccbserver.Config's VPN fields.
type vpnExit struct {
	on      bool
	senders *vpnSenders
	allow   []netip.Prefix
	deny    []netip.Prefix
	blocked []uint16
}

// configureVPN reads the knobs of both ends of jobs' networks: the one that
// serves jobs on v, and the one that dials for them.
func configureVPN(d *daemon.Daemon, v *vpnSocket, outboundProxy, proxyExit bool, daemonTargets []string, log *logging.Logger) (vpnExit, error) {
	cfg := d.Config()
	if err := v.configure(cfg, log); err != nil {
		return vpnExit{}, err
	}
	senders := &vpnSenders{}
	if err := senders.load(cfg); err != nil {
		return vpnExit{}, err
	}
	x, err := configureVPNExit(cfg, outboundProxy, proxyExit, log)
	x.senders = senders
	d.OnReconfig(senders.reconfig(log))
	if (x.on || proxyExit) && senders.policy.Load() == nil {
		log.Warn(logging.DestinationGeneral, "this broker carries jobs' traffic and CCB_VPN_ALLOW is not set: no broker may send jobs' traffic here")
	}
	if x.on && len(daemonTargets) == 0 {
		log.Warn(logging.DestinationGeneral, "CCB_VPN_EXIT is on and CCB_OUTBOUND_TARGET_ALLOWLIST is not set: "+
			"the hosts that send jobs' traffic may have daemons' connections made to any address but loopback and link-local ones, "+
			"whatever the CCB_VPN_ lists say")
	}
	return x, err
}

// vpnSenders is who may send jobs' traffic to this broker: CCB_VPN_ALLOW and
// CCB_VPN_DENY, which are written and matched as ALLOW_DAEMON and DENY_DAEMON
// are.
type vpnSenders struct {
	policy atomic.Pointer[authz.Policy] // nil lets nobody
}

// senderLists shows an authz.Policy the two lists as those of one level, and
// nothing of the others.
type senderLists struct {
	cfg         authz.ConfigGetter
	allow, deny string
}

func (l senderLists) Get(key string) (string, bool) {
	switch key {
	case "ALLOW_" + string(authz.PermAdministrator):
		return l.allow, true
	case "DENY_" + string(authz.PermAdministrator):
		return l.deny, l.deny != ""
	case "USE_POOL_USERNAME_EQUIVALENT":
		return l.cfg.Get(key)
	}
	return "", false
}

func (s *vpnSenders) load(cfg authz.ConfigGetter) error {
	l := senderLists{cfg: cfg}
	if v, ok := cfg.Get("CCB_VPN_ALLOW"); ok {
		l.allow = strings.Join(ccb.SplitBrokerList(v), ", ")
	}
	if v, ok := cfg.Get("CCB_VPN_DENY"); ok {
		if l.deny = strings.Join(ccb.SplitBrokerList(v), ", "); l.deny == "" {
			return errors.New("CCB_VPN_DENY names nobody")
		}
	}
	if l.allow == "" {
		s.policy.Store(nil)
		return nil
	}
	p, err := authz.NewPolicy(l, "")
	if err != nil {
		return err
	}
	s.policy.Store(p)
	return nil
}

func (s *vpnSenders) authorize(peerAddr, user string) bool {
	p := s.policy.Load()
	return p != nil && p.Authorize(string(authz.PermAdministrator), peerAddr, user)
}

// reconfig follows the lists, keeping the last ones that could be read.
func (s *vpnSenders) reconfig(log *logging.Logger) func(*config.Config) {
	return func(cfg *config.Config) {
		if err := s.load(cfg); err != nil {
			log.Error(logging.DestinationSecurity, "keeping the previous CCB_VPN_ALLOW and CCB_VPN_DENY", "error", err)
		}
	}
}

// configureVPNExit reads the knobs of a broker that dials for jobs: for
// their VPNs (CCB_VPN_EXIT) or their proxies (proxyExit, from
// CCB_JOB_PROXY_TARGET_ALLOWLIST). The deny-list and blocked ports apply to
// both.
func configureVPNExit(cfg *config.Config, outboundProxy, proxyExit bool, log *logging.Logger) (vpnExit, error) {
	on := configBool(cfg, "CCB_VPN_EXIT", false)
	if !on && !proxyExit {
		return vpnExit{}, nil
	}
	if !outboundProxy {
		if on {
			return vpnExit{}, errors.New("CCB_VPN_EXIT needs CCB_OUTBOUND_PROXY = true")
		}
		return vpnExit{}, errors.New("CCB_JOB_PROXY_TARGET_ALLOWLIST needs CCB_OUTBOUND_PROXY = true")
	}
	x := vpnExit{on: on, blocked: ccbserver.DefaultVPNBlockedPorts}
	// A knob set to nothing is an error here, not the default: an allow-list
	// or a deny-list whose macro is missing must not open what it was to close.
	for _, k := range []struct {
		name  string
		parse func(v string) error
	}{
		{"CCB_VPN_TARGET_ALLOWLIST", func(v string) (err error) { x.allow, err = ccbserver.ParseJobNetworks(v); return }},
		{"CCB_VPN_TARGET_DENYLIST", func(v string) (err error) { x.deny, err = ccbserver.ParseJobNetworks(v); return }},
		{"CCB_VPN_BLOCKED_PORTS", func(v string) (err error) {
			x.blocked, err = ccbserver.ParseJobPorts(ccb.SplitBrokerList(v))
			return
		}},
	} {
		if v, ok := cfg.Get(k.name); ok {
			if err := k.parse(v); err != nil {
				return vpnExit{}, fmt.Errorf("%s: %w", k.name, err)
			}
		}
	}
	where := "every public address"
	if len(x.allow) > 0 {
		where = fmt.Sprint(x.allow)
	}
	if !on {
		log.Info(logging.DestinationGeneral, "job proxy traffic is checked against",
			"deny", fmt.Sprint(x.deny), "blocked_ports", fmt.Sprint(x.blocked))
		return x, nil
	}
	log.Info(logging.DestinationGeneral, "carrying job traffic", "to", where,
		"but_not", fmt.Sprint(x.deny), "blocked_ports", fmt.Sprint(x.blocked))
	return x, nil
}
