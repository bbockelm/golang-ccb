// Command htc-ccb runs an HTCondor Condor Connection Broker (CCB) server as
// a Go daemon. It is intended to behave like the CCB embedded in the
// condor_collector: it loads its policy from the HTCondor configuration, runs
// under condor_master (DC_SET_READY / DC_CHILDALIVE), and accepts connections
// on its command socket: the one condor_master passes it, an endpoint on the
// host's condor_shared_port, or a TCP port of its own when it runs alone.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	htcondor "github.com/htcondor/golang-htcondor"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"
	"github.com/htcondor/golang-htcondor/logging"
	"github.com/htcondor/golang-htcondor/sessioncache"
	"github.com/htcondor/golang-htcondor/sessioncache/sqlite"

	ccbserver "github.com/bbockelm/golang-ccb"
	"golang.org/x/term"

	"github.com/bbockelm/golang-ccb/transport/cmdcarrier"
	"github.com/bbockelm/golang-ccb/transport/splice"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// streamingVersionString advertises a CondorVersion at or above the streaming
// support threshold so streaming-capable requesters proceed.
//
// Derived from cedar's own ccb.StreamingMinVersion rather than written out.
// A hardcoded version silently falls below the gate the moment cedar raises
// it, and the symptom is remote: nested routing fails with "entry broker does
// not support streaming" even though this broker implements it. That is
// exactly what a literal 25.12.0 did when cedar moved the minimum to 25.13.0.
var streamingVersionString = fmt.Sprintf(
	"$CondorVersion: %s 2026-06-21 BuildID: htc-ccb GitSHA: dev $",
	ccb.StreamingMinVersion,
)

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "top" {
		err = runTop(os.Args[2:])
	} else {
		err = run()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "htc-ccb:", err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", ":9618", "TCP address of the broker's command port when it runs alone (no condor_master, no condor_shared_port). Given explicitly, it is also bound and served beside the socket condor_master passes or the shared-port endpoint; contacts still name that socket")
	public := flag.String("public", "", "address advertised in CCB contacts; defaults to the shared-port address (host:port?sock=ID), else the command socket's address")
	// condor_master appends these standard DaemonCore flags when it launches a
	// daemon that is not in its built-in list (see masterDaemon.cpp); accept them
	// so flag.Parse() does not reject our launch. -local-name additionally scopes
	// config lookups (CCB.<key> / <local-name>.<key> beat the bare key).
	localName := flag.String("local-name", "", "HTCondor subsystem local-name; passed by condor_master. Used as a config-lookup prefix.")
	sock := flag.String("sock", "", "shared-port id, as for any DaemonCore daemon. In CCB_ARGS, condor_master names the endpoint it passes down after it; when no endpoint is passed down, the broker registers this id with the host's condor_shared_port itself. Unset, the id is generated (<name>_<pid>_<random>) and changes with the process that chose it")
	// In CCB_ARGS, -p makes condor_master create the command socket on that
	// port before it starts the broker, so daemons started alongside it can
	// connect at once. The master leaves -p in the arguments.
	_ = flag.Int("p", 0, "command port, for condor_master to create before starting the broker (set it in CCB_ARGS). The socket is inherited via CONDOR_INHERIT.")
	carrierSplice := flag.Bool("carrier-splice", false, "run as a splice helper: accept connections on -listen and copy each onto its own stream of the carrier taken from stdin. Terminates no CEDAR, reads no configuration and holds no credentials -- the authorization boundary stays at the broker that started it. This is what an SSH carrier runs when it stages this binary instead of the smaller htc-ccb-splice; `ssh <node> htc-ccb -carrier-splice -listen <addr>`. Starts no daemon.")
	carrierStdio := flag.Bool("carrier-stdio", false, "take this process's stdin and stdout as the carrier to the outside CCB, and run as the inside broker over it. This is what `ssh <node> htc-ccb -carrier-stdio` starts at the far end of a cmd: carrier: the broker joins the pool through the pipe it was started with and binds no port of its own to reach the outside. Adds stdio: to the front of CCB_OUTBOUND_NEXT_HOP.")
	finishLogin := flag.String("finish-login", "", "attach to the broker at this `address` and finish a login it is waiting on: the broker's ssh carrier asks for a password or a one-time code, this prints the question and sends back the answer. Attaching also releases a carrier that parked for want of a person, so it retries at once. Starts no daemon.")
	carrierCheck := flag.Bool("carrier-check", false, "check that the configured carrier can reach the outside CCB (proxy, CONNECT, TLS, token, CEDAR handshake), print a per-stage report, and exit non-zero if any stage fails. Starts no daemon; a diagnostic to run by hand when a node cannot reach its broker.")
	webTransportCheck := flag.Bool("carrier-check-webtransport", false, "check whether the WebTransport carrier (HTTP/3 over UDP) gets through to each configured wss:// or wts:// next hop, print a per-stage report, and exit non-zero if it does not. Starts no daemon.")
	flag.Parse()
	checkOnly(carrierCheck, *webTransportCheck)

	// Whether the operator set -listen: if so it is bound even when the
	// broker has a command socket from condor_master or condor_shared_port.
	listenExplicit := flagWasSet("listen")

	// Claim stdin and stdout for the carrier before anything else runs. The
	// pipe carries a framed protocol, so one line written to stdout in between
	// -- a config loader's warning, a startup banner -- would corrupt it, and
	// the symptom would be an unintelligible yamux error at the far end.
	// Claiming here also points stdout at stderr, so a later stray write is
	// harmless.
	// A splice helper needs nothing this process would otherwise set up -- no
	// configuration, no daemon, no listeners -- so it runs here, before any of
	// it. Same claim on stdout as -carrier-stdio below, for the same reason.
	if *carrierSplice {
		return runCarrierSplice(*listen)
	}

	var stdioPipe net.Conn
	if *carrierStdio {
		var err error
		if stdioPipe, err = cmdcarrier.Stdio(nil); err != nil {
			return err
		}
	}

	cfg, err := config.NewWithOptions(config.ConfigOptions{Subsystem: "CCB", LocalName: *localName})
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	// Bind a WebSocket carrier's port before daemon.New drops privileges: the
	// condor user cannot bind a port below 1024, and site proxies allow
	// CONNECT only to 443.
	early := bindCarrierEarly(cfg, *carrierCheck, *finishLogin)
	jobs := bindVPNEarly(cfg, *carrierCheck, *finishLogin)

	// Bootstrap logging and condor_master integration. New drops privileges to
	// the condor user (when started as root), so anything opened after this owns
	// its files as condor.
	d, err := daemon.New(daemon.Options{Subsys: "CCB", Config: cfg})
	if err != nil {
		return err
	}
	log := d.Logger()
	// Route the cedar security/server package's slog output to the daemon log so
	// handshake diagnostics land in CcbLog rather than a discarded stderr.
	slog.SetDefault(d.Slog())
	defer early.close()
	early.report(log)
	defer jobs.close()

	// CCB_LISTEN / CCB_PUBLIC stand in for -listen / -public when the flag was
	// not given. A staged broker needs them: the SSH carrier starts the remote
	// process with `env -i` and a configuration file of our choosing, and that
	// file is the only channel to it -- there is no command line to edit on a
	// host we do not install on. The default :9618 is also the one port a
	// login node most likely already has in use, so a staged broker that
	// cannot be told otherwise fails to start with EADDRINUSE.
	if !listenExplicit {
		if v := configString(cfg, "CCB_LISTEN", ""); v != "" {
			*listen = v
			listenExplicit = true
		}
	}
	if *public == "" {
		*public = configString(cfg, "CCB_PUBLIC", "")
	}

	// Session-cache persistence: open the store *after* New so its database file
	// is condor-owned (not root-owned), then restore + arrange snapshots. The
	// signing keys it reads are root-owned and loaded as root via droppriv.
	//
	// The session cache is advisory — it only lets clients resume sessions across
	// a restart. If it cannot be opened or restored (missing signing keys,
	// unwritable path, ...), log and run without it rather than refusing to start.
	// sharedStore, when the session cache is a shared SQLite database, lets the
	// CCB reconnect store persist into the *same* physical file, encrypted under
	// the same key (see the reconnect wiring below).
	var sharedStore sqlite.SharedStore
	if sessionStore, err := buildSessionStore(cfg); err != nil {
		log.Warn(logging.DestinationGeneral, "session-cache persistence unavailable; continuing without it", "error", err)
	} else if sessionStore != nil {
		defer sessionStore.Close()
		if err := d.EnableSessionPersistence(sessionStore, 0); err != nil {
			log.Warn(logging.DestinationGeneral, "restoring the session cache failed; continuing without restored sessions", "error", err)
		}
		if ss, ok := sessionStore.(sqlite.SharedStore); ok {
			sharedStore = ss
		}
	}

	// The command socket: condor_master's (shared-port endpoint or command
	// socket), an endpoint on the host's condor_shared_port, or -listen when
	// the broker runs alone; and an explicit -listen besides. See
	// openCommandSocket.
	cmdSock, err := openCommandSocket(d, *listen, listenExplicit, *sock, *localName, *carrierCheck || *finishLogin != "", log)
	if err != nil {
		return err
	}
	ln := cmdSock.ln
	defer cmdSock.close()

	// Address advertised inside CCB contact strings ("<public>#<id>").
	pub, err := advertisedAddress(d, cmdSock, *public, log)
	if err != nil {
		return err
	}

	// Server security policy from the HTCondor configuration (SEC_* knobs), so
	// this broker authenticates clients with the same policy and keys as the
	// collector's CCB: GetServerSecurityConfig loads the server-side credentials
	// (SSL server cert/key, token signing keys, trust domain) needed to *verify*
	// presented authentications; d.ServerSecurityConfig adds this daemon's
	// shared-port id, which an HTCondor 25.14+ FS client's channel binding names.
	// This is the policy of a command registered at no level; newBroker has
	// every other command negotiate under its own level's SEC_<level>_*, as the
	// collector's CCB does (CCB_REGISTER at DAEMON, CCB_REQUEST at READ). A
	// relayed connection is spliced as raw sockets after the broker's reply, so
	// the broker session's crypto never touches the relayed bytes; the two real
	// peers run their own end-to-end CEDAR security over the relay.
	sec, err := d.ServerSecurityConfig(ccb.CommandRegister, "DAEMON")
	if err != nil {
		return fmt.Errorf("building security config: %w", err)
	}
	sec.RemoteVersion = streamingVersionString
	if cmdSock.renamed(d) {
		sec.SharedPortID = cmdSock.sharedPortID
	}

	// Reload the server's credentials (signing keys, SSL key/cert) on SIGHUP, the
	// HTCondor reconfigure convention, so a rotated key or renewed certificate is
	// picked up without a restart.
	if rl, ok := sec.Credentials.(htcondor.CredentialReloader); ok {
		d.OnReconfig(func(*config.Config) { rl.Reload() })
	}

	// Reconnect persistence lives in the *same* physical SQLite file as the
	// session cache (CCB_SESSION_CACHE_FILE), encrypted at rest under the same
	// key: registered targets keep their CCBID (and advertised sinful) across
	// drops and broker restarts. The store batches writes (~50ms) so a burst of
	// registrations does not fsync per connection. Without a shared session
	// database, reconnect state lives only for the process lifetime.
	var store ccbserver.ReconnectStore
	if sharedStore != nil {
		store, err = ccbserver.OpenSharedReconnectStore(
			sharedStore.SharedDB(), sharedStore.Seal, sharedStore.Unseal,
			50*time.Millisecond, d.Slog())
		if err != nil {
			return fmt.Errorf("opening reconnect store: %w", err)
		}
		defer store.Close()
		sessionFile, _ := d.Config().Get("CCB_SESSION_CACHE_FILE")
		log.Info(logging.DestinationGeneral, "ccb reconnect persistence enabled (shared, encrypted)", "file", sessionFile)
	}

	// Outbound-proxy (exit) mode: enable the CCB_PROXY_CONNECT handler and its
	// target allow-list from config. The exit dials targets
	// directly, so it needs no CCB client credentials.
	outboundProxy := configBool(d.Config(), "CCB_OUTBOUND_PROXY", false)
	outboundAllowlist := ccb.SplitBrokerList(configString(d.Config(), "CCB_OUTBOUND_TARGET_ALLOWLIST", ""))
	jobExit, err := configureVPN(d, jobs, outboundProxy, outboundAllowlist, log)
	if err != nil {
		return err
	}

	// Inside-CCB roles: when CCB_OUTBOUND_NEXT_HOP is set this broker forwards
	// outbound proxy requests to that next hop AND registers upstream with it for
	// inbound tunneling (§5). Both make this broker a CCB *client* of the next hop,
	// so build a client-side security config (this daemon's own credentials)
	// under SEC_CLIENT_*, as an HTCondor daemon's CCB client does.
	nextHops, nextHopSec, upstream, err := insideRole(d, *carrierStdio, log)
	if err != nil {
		return err
	}

	// Non-TCP carrier wiring (see docs/TRANSPORTS.md). CCB_CARRIER_LISTEN makes
	// this (outside) CCB accept inside CCBs over a filesystem ("fs:<dir>") or
	// WebSocket ("ws://" / "wss://") carrier; a ws/wss Upstream/next-hop makes
	// this (inside) CCB dial one.
	cc, err := buildCarrierSettings(d.Config(), sec, strings.Join(nextHops, ", "), upstream, d.Slog())
	if err != nil {
		return err
	}
	cc.pipe = stdioPipe
	if cc.sciTokens != nil {
		d.OnReconfig(cc.sciTokens.load)
	}
	logCarrierSettings(log, cc)

	// CCB_DIAL_REFUSE_LOCAL_ADDRESSES refuses loopback and link-local
	// destinations in the reverse connects a requester's address directs (the
	// outbound proxy refuses them regardless).
	var dialControl func(network, address string, c syscall.RawConn) error
	if configBool(d.Config(), "CCB_DIAL_REFUSE_LOCAL_ADDRESSES", false) {
		dialControl = ccbserver.RefuseLocalAddresses
	}

	// OpenTelemetry tracing, off unless CCB_OTEL_ENDPOINT is set. Read after
	// daemon.New dropped privileges: the token file is opened as root through
	// droppriv, which needs root only in the saved set.
	traceHooks, stopTracing := startTracing(cfg, log)
	defer stopTracing()

	// The address blocks known to authorize survive a restart in $(SPOOL),
	// unless CCB_TRUST_FILE puts them elsewhere.
	trustFile := trustFilePath(d.Config())
	_ = warnTrustFilePreen(log, d.Config(), trustFile)

	srv, az, err := newBroker(d, ccbserver.Config{
		PublicAddress:                    pub,
		Security:                         sec,
		ReconnectStore:                   store,
		ReconnectAllowAnyIP:              configBool(d.Config(), "CCB_RECONNECT_ALLOWED_FROM_ANY_IP", false),
		OutboundProxy:                    outboundProxy,
		OutboundTargetAllowlist:          outboundAllowlist,
		VPNExit:                          jobExit.on,
		VPNAuthorizer:                    jobExit.senders.authorize,
		VPNTargetAllowlist:               jobExit.allow,
		VPNTargetDenylist:                jobExit.deny,
		VPNBlockedPorts:                  jobExit.blocked,
		VPNOwnCarrier:                    configBool(d.Config(), "CCB_VPN_OWN_TUNNEL", false),
		OutboundNextHops:                 nextHops,
		OutboundNextHopSecurity:          nextHopSec,
		Upstream:                         upstream,
		CarrierListen:                    cc.listen,
		CarrierInner:                     early.ln,
		CarrierWebTransport:              cc.webTransport,
		CarrierWebTransportConn:          early.udp,
		CarrierWebTransportMaxStreams:    cc.maxStreams,
		CarrierTLS:                       cc.tls,
		CarrierTokenVerify:               cc.verify,
		CarrierUnauthenticated:           cc.unauthenticated,
		CarrierMaxSessions:               cc.maxSessions,
		CarrierHTTPSMaxSessions:          cc.httpsMaxSessions,
		CarrierHTTPSAuthorizedBytes:      cc.httpsAuthorizedBytes,
		CarrierMaxUnauthorized:           cc.maxUnauthorized,
		CarrierMaxPerSource:              cc.maxPerSource,
		CarrierPipeProbation:             cc.probation,
		CarrierPipeProbationOff:          cc.probationOff,
		CarrierPipeFirstBytes:            cc.firstBytes,
		CarrierPipeFirstBytesOff:         cc.firstBytesOff,
		CarrierMaxUnauthorizedPerSource:  cc.maxUnauthPerSource,
		CarrierMaxUnauthorizedStreams:    cc.unauthStreams,
		CarrierMaxUnauthorizedStreamsOff: cc.unauthStreamsOff,
		CarrierClientTLS:                 cc.clientTLS,
		CarrierToken:                     cc.token,
		CarrierTokenSource:               cc.tokenSource,
		CarrierProxy:                     cc.proxy,
		CarrierKeepalive:                 cc.keepalive,
		CarrierFallback:                  cc.fallback,
		CarrierWebTransportOnly:          cc.webTransportOnly,
		CarrierPollHold:                  cc.pollHold,
		CarrierCommandEnv:                cc.commandEnv,
		CarrierCommandDir:                cc.commandDir,
		CarrierCommandGrace:              cc.commandGrace,
		CarrierRetryInitial:              cc.retryInitial,
		CarrierRetryMax:                  cc.retryMax,
		CarrierPipe:                      cc.pipe,
		CarrierSSH:                       cc.ssh,
		OperatorWait:                     cc.operatorWait,
		DialControl:                      dialControl,
		TrustFile:                        trustFile,
		StatsWindow:                      configSeconds(cfg, "STATISTICS_WINDOW_SECONDS"),
		StatsQuantum:                     configSeconds(cfg, "STATISTICS_WINDOW_QUANTUM"),
		Tracing:                          traceHooks,
		Logger:                           d.Slog(),
	})
	if err != nil {
		return err
	}
	if cmdSock.renamed(d) {
		bindSharedPortID(srv.CommandServer(), cmdSock.sharedPortID)
	}

	if *finishLogin != "" {
		return runFinishLogin(d, *finishLogin)
	}
	if *carrierCheck {
		return runCheck(srv, *webTransportCheck)
	}

	log.Info(logging.DestinationGeneral, "htc-ccb starting",
		"public", pub, "listen", ln.Addr().String(), "sock", cmdSock.sharedPortID, "listeners", len(cmdSock.listeners()), "under_master", d.UnderMaster())

	return serveBroker(context.Background(), d, srv, az, jobs, cmdSock.advertised, cmdSock.listeners()...)
}

// logCarrierSettings records what the carrier was configured with, before
// anything tries to use it.
//
// The proxy's SOURCE matters as much as its value: an operator reading a log
// otherwise cannot tell a deliberate CCB_CARRIER_PROXY override from the site
// environment leaking in, and those are corrected in different files.
func logCarrierSettings(log *logging.Logger, cc carrierSettings) {
	if isWSCarrier(cc.listen) {
		log.Info(logging.DestinationGeneral, "CCB carrier listener enabled",
			"carrier", cc.listen, "upgrade_auth", carrierAuthName(cc.unauthenticated))
		if cc.unauthenticated {
			// The upgrade is open, so the broker is only as safe as its ALLOW_
			// policy -- which over a carrier cannot use host terms at all: a
			// WebSocket peer reports no network address, so host-only rules match
			// nothing and refuse every registration.
			log.Info(logging.DestinationGeneral,
				"carrier upgrades accept no bearer token; peers are authenticated by the CEDAR handshake on their first command",
				"note", "carrier peers have no network address, so host-based ALLOW_DAEMON entries never match them -- an identity-based entry is required")
		}
	}
	// Not inside the check above: an inside broker dials a carrier without
	// serving one, and the proxy it dials through is what it most needs logged.
	if cc.proxySource != "" {
		log.Info(logging.DestinationGeneral, "CCB carrier proxy configuration", "source", cc.proxySource)
	}
}

// carrierCheckTimeout bounds the startup health check. It is generous because
// every stage it walks is one a slow site proxy can legitimately take seconds on,
// and the check is diagnostic -- a slow pass is still a pass.
const carrierCheckTimeout = 60 * time.Second

// logCarrierCheck walks the carrier's stages at startup, before anything depends
// on it, so a site-policy problem (unreachable proxy, refused CONNECT,
// intercepted TLS, rejected token, mismatched credentials) is named once, up
// front, instead of appearing as a retry loop against an opaque dial failure.
//
// Never fatal: the proxy may be transiently down and the broker's own loops keep
// retrying; a node whose tunnel is down refuses registrations rather than
// handing out an address the pool cannot reach. Run -carrier-check by hand to
// see the same report without starting a daemon.
func logCarrierCheck(log *logging.Logger, srv *ccbserver.Server, ctx context.Context) {
	if !srv.HasCarrier() {
		return
	}
	for _, res := range srv.CheckCarriers(ctx) {
		if err := res.Err(); err != nil {
			log.Warn(logging.DestinationGeneral, "carrier health check failed; the broker will keep retrying",
				"carrier", res.URL, "route", res.Route, "error", err)
		} else {
			log.Info(logging.DestinationGeneral, "carrier health check passed",
				"carrier", res.URL, "route", res.Route)
		}
		for _, line := range strings.Split(strings.TrimRight(res.String(), "\n"), "\n") {
			log.Info(logging.DestinationGeneral, "carrier check: "+line)
		}
	}
}

// runCarrierCheck implements -carrier-check: print the per-stage report to
// stdout, for each carrier, and exit non-zero if any failed. This is a
// diagnostic an administrator runs on a node that cannot reach its broker, so
// the failure it reports is the one a human reads.
func runCarrierCheck(srv *ccbserver.Server) error {
	if !srv.HasCarrier() {
		return fmt.Errorf("-carrier-check: no carrier is configured (set CCB_OUTBOUND_NEXT_HOP or the upstream broker to a ws://, wss:// or fs: address)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), carrierCheckTimeout)
	defer cancel()
	var errs []error
	for _, res := range srv.CheckCarriers(ctx) {
		fmt.Print(res.String())
		if err := res.Err(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// newBroker creates the CCB server with the daemon's ALLOW_/DENY_ policy and
// the DaemonCore commands (DC_NOP*, DC_RECONFIG, DC_OFF*) on its command
// socket. A peer must be authorized for the command it sends -- CCB_REGISTER
// (DAEMON or ADVERTISE_*) / CCB_REQUEST (READ), like the collector's CCB. The
// policy is rebuilt on every reconfig and has the holes C++ DaemonCore punches
// (condor_master's family session among them); the server consults it for
// every command, so a reload applies to the next one.
//
// Each command negotiates under the security policy of the first level it is
// registered at (d.InstallSecurityLevels), as DaemonCore does: CCB_REGISTER
// under SEC_DAEMON_*, CCB_REQUEST under SEC_READ_*, DC_RECONFIG under
// SEC_ADMINISTRATOR_*. Every level's policy advertises cfg.Security's
// RemoteVersion (InstallSecurityLevels copies the base policy's), which
// requesters gate streaming and outbound mode on.
func newBroker(d *daemon.Daemon, cfg ccbserver.Config) (*ccbserver.Server, *daemon.Authz, error) {
	az, err := d.NewAuthz(daemon.AuthzOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("building authorization policy: %w", err)
	}
	cfg.Authorizer = az.Authorize
	// Rate limits come from the configuration (CCB_LIMIT_*) and follow it on
	// reconfig, as the authorization policy does.
	limits, err := brokerLimits(d.Config(), cfg.Inside())
	if err != nil {
		return nil, nil, fmt.Errorf("rate limits: %w", err)
	}
	cfg.Limits = limits
	// Source lockouts are recorded in the audit journal (CCB_AUDIT_LOG), the
	// interface a site's fail2ban or firewall automation reads.
	// Registrations and requests are recorded there too when
	// CCB_AUDIT_REGISTRATIONS / CCB_AUDIT_REQUESTS ask for them; both follow
	// reconfig.
	if j := d.Audit(); j != nil {
		cfg.LockoutJournal = j
		cfg.AuditJournal = j
	}
	cfg.AuditEvents = auditEvents(d.Config())
	srv, err := ccbserver.New(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("creating CCB server: %w", err)
	}
	logLimits(d.Logger(), srv.Limits()) // with the prefix-to-AS table the server loaded
	warnPreenedSpoolFiles(d.Logger(), d.Config(), srv.Limits().ASNDownload)
	d.OnReconfig(func(c *config.Config) {
		reloadLimits(d.Logger(), srv, c)
		warnPreenedSpoolFiles(d.Logger(), c, srv.Limits().ASNDownload)
		srv.SetAuditEvents(auditEvents(c))
	})
	cs := srv.CommandServer()
	d.RegisterDefaultCommands(cs)
	if err := d.InstallSecurityLevels(cs); err != nil {
		return nil, nil, fmt.Errorf("building per-level security policy: %w", err)
	}
	return srv, az, nil
}

// auditEvents reads which registrations and requests go in the audit
// journal. Registrations and requests are off by default: a busy broker
// answers far more of them than anything else it records. Jobs' flows are on:
// they are what says which job a connection from the exit's address was.
func auditEvents(cfg interface{ Get(string) (string, bool) }) ccbserver.AuditEvents {
	return ccbserver.AuditEvents{
		Registrations: configBool(cfg, "CCB_AUDIT_REGISTRATIONS", false),
		Requests:      configBool(cfg, "CCB_AUDIT_REQUESTS", false),
		JobFlows:      configBool(cfg, "CCB_AUDIT_JOB_FLOWS", true),
	}
}

// serveBroker starts srv's background work and serves its command socket on
// every listener until d shuts down, logging each command the policy refuses.
// When the daemon keeps an audit journal (CCB_AUDIT_LOG), the server's
// security events are recorded in it and it is served over AUDIT_READ.
// StartBackground puts source-lockout scoring in front of the hook az.Serve
// installs, so it sees every event whether or not there is a journal.
//
// A tunneling broker verifies its carrier BEFORE serving, because
// ServeListeners reports the daemon ready to condor_master (DC_SET_READY) as
// soon as the accept loops are up, and the master starts this node's remaining
// daemons on that signal. Readiness should mean the broker can do its job: if
// it cannot reach its outside CCB, an EP started behind it has nowhere to go.
//
// myAddress is the command socket's sinful when it is not the one d knows
// (an endpoint registered here under -sock or -local-name); "" otherwise.
func serveBroker(ctx context.Context, d *daemon.Daemon, srv *ccbserver.Server, az *daemon.Authz, jobs *vpnSocket, myAddress string, lns ...net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// az.Serve installs the audit hook on the command server and registers
	// AUDIT_READ on it, so it runs before StartBackground: the carrier
	// listener and the upstream registration serve connections on the same
	// command server, and must not race that setup or miss the journal.
	serve := az.Serve(srv.CommandServer(), d.Slog())
	srv.StartBackground(ctx)

	// A broker whose carrier can never be re-established has no way back to the
	// pool and no way for anyone to reach it. That is only reachable for a
	// stdio carrier, where the pipe came from the process that started this one
	// -- normally an ssh session that has now ended -- so shut down and let the
	// parent see us exit, rather than idling unreachably until something
	// notices.
	go func() {
		select {
		case <-srv.CarrierExhausted():
			cancel()
		case <-ctx.Done():
		}
	}()

	// The collector ad (CCB_ADVERTISE), which reports a carrier still
	// coming up as well as one that is up. On the way out its loop
	// invalidates the ad, which stop waits for.
	adv := newAdvertiser(ctx, d, srv, myAddress)
	defer adv.stop()

	// Until this returns, so that a restarted broker finds the socket gone.
	waitTop := startTop(ctx, d.Config(), d.Slog(), srv.Activity)
	defer func() { cancel(); waitTop() }()

	waitJobs, err := jobs.start(ctx, srv, d.Slog())
	if err != nil {
		return err
	}
	defer func() { cancel(); waitJobs() }()

	awaitCarrierReady(ctx, d, srv)
	err = d.ServeListeners(ctx, serve, lns...)
	// Let the broker save what it learned before the process exits.
	cancel()
	if !srv.WaitBackground(10 * time.Second) {
		d.Logger().Warn(logging.DestinationGeneral, "the broker's background work did not finish within 10 s of shutdown; the known address blocks may not have been saved")
	}
	return err
}

// awaitCarrierReady waits for the tunnel before the daemon reports itself
// ready, and checks the carriers alongside.
//
// It is deliberately not fatal. A broker that refused to start would be
// restarted by condor_master in a loop, destroying the very diagnosis the staged
// report just produced, and the proxy it could not reach a moment ago may be
// back a moment later -- the broker's own loops keep retrying either way. So a
// failure here is loud and the daemon carries on; what protects correctness is
// that an inside CCB refuses to hand out a contact until it is tunnel-ready, so
// an EP cannot be given an unroutable address in the meantime.
//
// The carrier checks run in the background and are logged when they finish:
// readiness waits only for the tunnel, so a dead carrier does not hold it back
// when another has already carried the registration.
func awaitCarrierReady(ctx context.Context, d *daemon.Daemon, srv *ccbserver.Server) {
	awaitTunnel(ctx, d.Logger(), srv, carrierReadyTimeout(d.Config()))
}

// awaitTunnel is awaitCarrierReady's body. The channel it returns is closed
// when the carrier checks have finished.
func awaitTunnel(ctx context.Context, log *logging.Logger, srv *ccbserver.Server, timeout time.Duration) <-chan struct{} {
	checked := make(chan struct{})
	if !srv.HasCarrier() {
		close(checked)
		return checked
	}
	go func() {
		defer close(checked)
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		logCarrierCheck(log, srv, cctx)
	}()

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The authoritative signal for an inside CCB: upstream registration has
	// completed, so the contacts it hands out will nest. Returns at once for a
	// broker with no upstream, where the check above is the whole story.
	if err := srv.WaitTunnelReady(cctx); err != nil {
		log.Warn(logging.DestinationGeneral,
			"reporting ready without a tunnel: this broker has not registered with its outside CCB, so it cannot hand out routable contacts yet",
			"waited", timeout, "error", err)
		return checked
	}
	log.Info(logging.DestinationGeneral, "carrier ready", "tunnel_contact", srv.TunnelContact())
	return checked
}

// carrierKeepalive is how often an idle carrier sends a keepalive.
// CCB_CARRIER_KEEPALIVE is in seconds; unset uses carrier.DefaultKeepalive.
//
// This is a network-policy setting, not a liveness one. A quiet carrier produces
// no other traffic, so the keepalive is the only thing stopping a site proxy
// from reclaiming the tunnel as idle -- and when it is too slow the failure is
// silent: the carrier is dropped and transparently rebuilt, so everything still
// works while the node churns a new connection through the proxy each time. Set
// it comfortably below the shortest idle timeout on the path (squid's
// read_timeout, and any load balancer in front of the broker).
func carrierKeepalive(cfg *config.Config) time.Duration {
	v, ok := cfg.Get("CCB_CARRIER_KEEPALIVE")
	if !ok {
		return 0
	}
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// carrierReadyTimeout bounds the wait before the daemon reports ready.
// CCB_CARRIER_READY_TIMEOUT is in seconds.
func carrierReadyTimeout(cfg *config.Config) time.Duration {
	const def = 120 * time.Second
	v, ok := cfg.Get("CCB_CARRIER_READY_TIMEOUT")
	if !ok {
		return def
	}
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 {
		return def
	}
	return time.Duration(secs) * time.Second
}

// buildSessionStore constructs the encrypted session-cache store when
// CCB_SESSION_CACHE_FILE is configured, wrapping its DEK under the pool signing
// keys. Returns (nil, nil) when persistence is not enabled.
func buildSessionStore(cfg *config.Config) (sessioncache.SessionStore, error) {
	path, ok := cfg.Get("CCB_SESSION_CACHE_FILE")
	if !ok || path == "" {
		return nil, nil
	}
	keyMap, err := htcondor.LoadSigningKeys(cfg)
	if err != nil {
		return nil, fmt.Errorf("loading signing keys for session cache: %w", err)
	}
	keys := make([]sqlite.SigningKey, 0, len(keyMap))
	for id, material := range keyMap {
		keys = append(keys, sqlite.SigningKey{ID: id, Material: material})
	}
	store, err := sqlite.Open(path, keys, slog.Default())
	if err != nil {
		return nil, fmt.Errorf("opening session cache store: %w", err)
	}
	slog.Default().Info("ccb session cache persistence enabled", "file", path, "signing_keys", len(keys))
	return store, nil
}

// isWSCarrier reports whether addr names a carrier served by the WebSocket
// listener: ws:// or wss://, or http:// or https:// for the HTTPS carrier that
// shares it.
func isWSCarrier(addr string) bool {
	for _, p := range []string{"ws://", "wss://", "http://", "https://"} {
		if strings.HasPrefix(addr, p) {
			return true
		}
	}
	return false
}

// bindCarrierListener binds the TCP port of a ws:// or wss:// CCB_CARRIER_LISTEN.
// It returns nil, nil for any other carrier, or none.
// earlyCarrier is the carrier listener bound before privileges are dropped.
type earlyCarrier struct {
	ln  net.Listener
	udp net.PacketConn // the WebTransport carrier's, at ln's address
	err error
}

// bindCarrierEarly binds the carrier listener unless htc-ccb runs as
// -carrier-check or -finish-login, which run beside a live broker and serve no
// carrier.
func bindCarrierEarly(cfg *config.Config, carrierCheck bool, finishLogin string) earlyCarrier {
	if carrierCheck || finishLogin != "" {
		return earlyCarrier{}
	}
	ln, err := bindCarrierListener(cfg)
	if err != nil {
		return earlyCarrier{err: err}
	}
	udp, err := bindWebTransport(cfg, ln)
	return earlyCarrier{ln: ln, udp: udp, err: err}
}

func (e earlyCarrier) close() {
	if e.ln != nil {
		_ = e.ln.Close()
	}
	if e.udp != nil {
		_ = e.udp.Close()
	}
}

// report logs a failed early bind. The server tries the bind again, as the
// condor user, and reports that.
func (e earlyCarrier) report(log *logging.Logger) {
	if e.err != nil {
		log.Warn(logging.DestinationGeneral, "could not bind the carrier listener before dropping privileges",
			"error", e.err)
	}
}

func bindCarrierListener(cfg *config.Config) (net.Listener, error) {
	v, _ := cfg.Get("CCB_CARRIER_LISTEN")
	v = strings.TrimSpace(v)
	if !isWSCarrier(v) {
		return nil, nil
	}
	u, err := url.Parse(v)
	if err != nil {
		return nil, fmt.Errorf("bad CCB_CARRIER_LISTEN %q: %w", v, err)
	}
	return net.Listen("tcp", u.Host)
}

// carrierSettings holds the resolved non-TCP carrier configuration for the CCB.
type carrierSettings struct {
	listen      string
	tls         *tls.Config
	verify      func(context.Context, string) (string, error)
	clientTLS   *tls.Config
	token       string
	tokenSource func(context.Context) (string, error)
	proxy       func(*http.Request) (*url.URL, error)
	proxySource string
	keepalive   time.Duration
	// pollHold is CCB_CARRIER_POLL_HOLD, for an https:// carrier.
	pollHold time.Duration
	// fallback is CCB_CARRIER_FALLBACK = https: a wss:// carrier whose upgrade
	// fails in the path falls back to the HTTPS carrier.
	fallback bool
	// webTransport is CCB_CARRIER_WEBTRANSPORT, webTransportOnly
	// CCB_CARRIER_FALLBACK = none for a wts:// carrier, and maxStreams
	// CCB_CARRIER_WEBTRANSPORT_MAX_STREAMS.
	webTransport     bool
	webTransportOnly bool
	maxStreams       int
	// sciTokens is the SciToken map file behind verify, reloaded on reconfig;
	// nil when there is no ws/wss listener or the carrier is unauthenticated.
	sciTokens *sciTokenMap
	// unauthenticated is CCB_CARRIER_AUTH = none: no bearer credential on the
	// upgrade, in either direction.
	unauthenticated bool
	maxSessions     int
	maxPerSource    int
	// httpsMaxSessions and maxUnauthorized are CCB_CARRIER_HTTPS_MAX_SESSIONS
	// and CCB_CARRIER_MAX_UNAUTHORIZED.
	httpsMaxSessions int
	maxUnauthorized  int
	// httpsAuthorizedBytes is CCB_CARRIER_HTTPS_AUTHORIZED_BYTES: 0 for the
	// default, negative for off.
	httpsAuthorizedBytes int64
	probation            time.Duration
	probationOff         bool
	firstBytes           time.Duration
	firstBytesOff        bool
	// maxUnauthPerSource is CCB_CARRIER_MAX_UNAUTHORIZED_PER_SOURCE.
	maxUnauthPerSource int
	// unauthStreams is CCB_CARRIER_MAX_UNAUTHORIZED_STREAMS.
	unauthStreams    int
	unauthStreamsOff bool
	// cmd: carrier child-process settings.
	commandEnv   []string
	commandDir   string
	commandGrace time.Duration
	// Backoff for an outside broker that obtains its pipes by reaching out.
	retryInitial time.Duration
	retryMax     time.Duration
	// pipe is a carrier pipe already claimed before the daemon started
	// logging, for -carrier-stdio.
	pipe net.Conn
	// ssh configures an ssh:// carrier.
	ssh ccbserver.SSHCarrierConfig
	// operatorWait bounds how long an attached administrator waits for the
	// broker to reach the point of asking something.
	operatorWait time.Duration
}

// readCarrierPipeLimits reads the limits on carrier pipes whose peers are not
// yet authorized.
func readCarrierPipeLimits(cfg *config.Config, cc *carrierSettings) {
	var secs int
	secs, cc.probationOff = knobOrOff(cfg, "CCB_CARRIER_PIPE_PROBATION")
	cc.probation = time.Duration(secs) * time.Second
	secs, cc.firstBytesOff = knobOrOff(cfg, "CCB_CARRIER_PIPE_FIRST_BYTES")
	cc.firstBytes = time.Duration(secs) * time.Second
	cc.maxUnauthPerSource = configInt(cfg, "CCB_CARRIER_MAX_UNAUTHORIZED_PER_SOURCE", 0)
	cc.unauthStreams, cc.unauthStreamsOff = knobOrOff(cfg, "CCB_CARRIER_MAX_UNAUTHORIZED_STREAMS")
}

// knobOrOff reads a knob whose explicit 0 turns its feature off while leaving
// it unset keeps the default; the two have to be told apart, so presence is
// read as well as value. It returns the value, 0 when unset, or off.
func knobOrOff(cfg *config.Config, key string) (n int, off bool) {
	v, ok := cfg.Get(key)
	if !ok || strings.TrimSpace(v) == "" {
		return 0, false
	}
	if n = configInt(cfg, key, -1); n <= 0 {
		return 0, true
	}
	return n, false
}

// buildCarrierSettings resolves the carrier knobs from config: the listener side
// (CCB_CARRIER_LISTEN + TLS + token verification for a ws/wss listener) and the
// client side (bearer token + CA for dialing a ws/wss upstream or next hop).
func buildCarrierSettings(cfg *config.Config, sec *security.SecurityConfig, outboundNextHop string, upstream *ccbserver.UpstreamConfig, log *slog.Logger) (carrierSettings, error) {
	var cc carrierSettings
	cc.listen, _ = cfg.Get("CCB_CARRIER_LISTEN")
	cc.commandDir, _ = cfg.Get("CCB_CARRIER_COMMAND_DIR")
	cc.commandEnv = carrierCommandEnv(cfg)
	cc.commandGrace = configSeconds(cfg, "CCB_CARRIER_COMMAND_GRACE")
	cc.retryInitial = configSeconds(cfg, "CCB_CARRIER_RETRY_INITIAL")
	cc.operatorWait = configSeconds(cfg, "CCB_OPERATOR_WAIT")
	cc.ssh = sshCarrierSettings(cfg)
	cc.retryMax = configSeconds(cfg, "CCB_CARRIER_RETRY_MAX")
	cc.maxSessions = configInt(cfg, "CCB_CARRIER_MAX_SESSIONS", 0)
	cc.httpsMaxSessions = configInt(cfg, "CCB_CARRIER_HTTPS_MAX_SESSIONS", 0)
	cc.maxUnauthorized = configInt(cfg, "CCB_CARRIER_MAX_UNAUTHORIZED", 0)
	cc.maxPerSource = configInt(cfg, "CCB_CARRIER_MAX_PER_SOURCE", 0)
	if v := configString(cfg, "CCB_CARRIER_HTTPS_AUTHORIZED_BYTES", ""); v != "" {
		n, err := ccbserver.ParseByteCount(v)
		if err != nil {
			return cc, fmt.Errorf("CCB_CARRIER_HTTPS_AUTHORIZED_BYTES: %w", err)
		}
		cc.httpsAuthorizedBytes = n
		if n == 0 {
			cc.httpsAuthorizedBytes = -1 // 0 turns it off
		}
	}
	readCarrierPipeLimits(cfg, &cc)
	if err := readWebTransport(cfg, &cc); err != nil {
		return cc, err
	}

	// CCB_CARRIER_AUTH selects the carrier's upgrade credential. "none" sends
	// and expects none: a token in the upgrade header is plaintext to any
	// TLS-intercepting proxy on the path, and the CEDAR handshake that follows
	// establishes the same identity without exposing a credential. Default
	// "token" keeps existing deployments as they are.
	switch v := strings.ToLower(strings.TrimSpace(configString(cfg, "CCB_CARRIER_AUTH", "token"))); v {
	case "token":
	case "none":
		cc.unauthenticated = true
	default:
		return cc, fmt.Errorf("CCB_CARRIER_AUTH must be \"token\" or \"none\", not %q", v)
	}

	if isWSCarrier(cc.listen) && !cc.unauthenticated {
		// Verify inside CCBs' bearer tokens: an HTCondor IDTOKEN (against our pool
		// signing key) or a SciToken mapped by CERTIFICATE_MAPFILE's SCITOKENS
		// lines. The SciToken settings go on a copy so the CEDAR command policy
		// in sec is unchanged.
		csec := *sec
		cc.sciTokens = applySciTokensConfig(cfg, &csec, log)
		cc.verify = ccbserver.BearerTokenVerifier(&csec)
	}
	if isWSCarrier(cc.listen) {
		if strings.HasPrefix(cc.listen, "wss://") || strings.HasPrefix(cc.listen, "https://") {
			certFile, _ := cfg.Get("CCB_CARRIER_TLS_CERT")
			keyFile, _ := cfg.Get("CCB_CARRIER_TLS_KEY")
			if certFile == "" || keyFile == "" {
				return cc, fmt.Errorf("CCB_CARRIER_LISTEN is %s but CCB_CARRIER_TLS_CERT / CCB_CARRIER_TLS_KEY are not set", strings.SplitN(cc.listen, ":", 2)[0]+"://")
			}
			cert, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				return cc, fmt.Errorf("loading carrier TLS cert/key: %w", err)
			}
			cc.tls = &tls.Config{Certificates: []tls.Certificate{cert}}
		}
	}

	// Client side: token + CA for dialing a ws/wss upstream or next hop.
	hops := ccbserver.SplitNextHops(outboundNextHop)
	if upstream != nil {
		hops = append(append(hops, upstream.BrokerAddrs...), upstream.BrokerAddr)
	}
	if slices.ContainsFunc(hops, dialsWebCarrier) {
		if cc.unauthenticated {
			// Deliberately no discovery: a node with no token still dials, and
			// nothing reaches a proxy on the path.
		} else if tok, ok := cfg.Get("CCB_CARRIER_TOKEN"); ok && tok != "" {
			cc.token = tok
		} else {
			cc.tokenSource = ccbserver.BearerTokenSource(clientTokenDir(cfg))
		}
		if caFile, ok := cfg.Get("CCB_CARRIER_CA_FILE"); ok && caFile != "" {
			tlsc, err := loadCarrierClientTLS(caFile)
			if err != nil {
				return cc, fmt.Errorf("loading carrier CA file: %w", err)
			}
			cc.clientTLS = tlsc
		}
		proxyFn, proxySource, err := buildCarrierProxy(cfg)
		if err != nil {
			return cc, err
		}
		cc.proxy = proxyFn
		cc.proxySource = proxySource
		cc.keepalive = carrierKeepalive(cfg)
		cc.pollHold = configSeconds(cfg, "CCB_CARRIER_POLL_HOLD")
		if err := readCarrierFallback(cfg, hops, &cc); err != nil {
			return cc, err
		}
	}
	return cc, nil
}

// buildCarrierProxy resolves how this (inside) CCB reaches a WebSocket carrier:
// directly, or through an HTTP proxy. A site that permits no outbound TCP except
// through a squid-style proxy is the reason the WebSocket carrier exists, so the
// proxy is first-class configuration rather than something inherited by accident
// from the environment.
//
//	CCB_CARRIER_PROXY unset   honour HTTPS_PROXY / NO_PROXY from the environment
//	CCB_CARRIER_PROXY = none  dial directly, overriding any environment proxy
//	CCB_CARRIER_PROXY = <url> always dial through that proxy (http://squid:3128)
//
// CCB_CARRIER_PROXY_CREDENTIAL_FILE names a file holding "user:password" for a
// proxy that requires authentication. It is a file rather than a config value
// because the configuration is world-readable, and it is re-read per dial so a
// rotated credential is picked up without a restart.
// clientTokenDir is the IDTOKEN directory htc-ccb's CEDAR client resolves from
// SEC_TOKEN_DIRECTORY or SEC_TOKEN_SYSTEM_DIRECTORY, so the carrier presents a
// token from the same place. It is "" if the client config cannot be built.
func clientTokenDir(cfg *config.Config) string {
	sec, err := htcondor.GetSecurityConfig(cfg, ccb.CommandRegister, "CLIENT")
	if err != nil || sec == nil {
		return ""
	}
	return sec.TokenDir
}

func buildCarrierProxy(cfg *config.Config) (func(*http.Request) (*url.URL, error), string, error) {
	raw := ""
	if v, ok := cfg.Get("CCB_CARRIER_PROXY"); ok {
		raw = strings.TrimSpace(v)
	}
	credFile := ""
	if v, ok := cfg.Get("CCB_CARRIER_PROXY_CREDENTIAL_FILE"); ok {
		credFile = strings.TrimSpace(v)
	}

	var base func(*http.Request) (*url.URL, error)
	var source string
	switch {
	case raw == "":
		// Nothing in the configuration: fall back to the site's environment. Use
		// the carrier's own resolver, not net/http's, which caches the environment
		// for the life of the process.
		base = wscarrier.ProxyFromEnvironment
		source = "environment (HTTPS_PROXY/NO_PROXY); set CCB_CARRIER_PROXY to override"
	case strings.EqualFold(raw, "none"):
		base = wscarrier.NoProxy
		source = "CCB_CARRIER_PROXY=none (direct, overriding any environment proxy)"
	default:
		u, err := url.Parse(raw)
		// A bare "squid.example:3128" is the shorthand an administrator is most
		// likely to write, and url.Parse reads it as scheme "squid.example" with
		// opaque "3128" -- no error, but no host either. Key the retry off the
		// missing host rather than a missing scheme, which that spelling has.
		if err != nil || u.Hostname() == "" {
			if retried, rerr := url.Parse("http://" + raw); rerr == nil && retried.Hostname() != "" {
				u, err = retried, nil
			}
		}
		if err != nil {
			return nil, "", fmt.Errorf("CCB_CARRIER_PROXY %q is not a URL: %w", raw, err)
		}
		// Hostname(), not Host: "http://://nonsense" parses cleanly with Host ":",
		// which is not a proxy anyone meant to configure.
		if u.Hostname() == "" {
			return nil, "", fmt.Errorf("CCB_CARRIER_PROXY %q names no host (want e.g. http://squid.example:3128)", raw)
		}
		base = func(*http.Request) (*url.URL, error) { return u, nil }
		source = "CCB_CARRIER_PROXY (overriding any environment proxy)"
	}

	if credFile == "" {
		return base, source, nil
	}
	// Validate once at startup so a missing or malformed credential file fails the
	// daemon rather than every carrier dial.
	if _, err := readProxyCredential(credFile); err != nil {
		return nil, "", err
	}
	return func(r *http.Request) (*url.URL, error) {
		u, err := base(r)
		if err != nil || u == nil {
			return u, err
		}
		cred, err := readProxyCredential(credFile)
		if err != nil {
			return nil, err
		}
		withAuth := *u
		withAuth.User = cred
		return &withAuth, nil
	}, source + " + CCB_CARRIER_PROXY_CREDENTIAL_FILE", nil
}

// readProxyCredential reads "user:password" from a credential file, refusing one
// that is world-readable (as HTCondor does for its own credential files).
func readProxyCredential(path string) (*url.Userinfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("CCB_CARRIER_PROXY_CREDENTIAL_FILE: %w", err)
	}
	if st.Mode().Perm()&0o004 != 0 {
		return nil, fmt.Errorf("CCB_CARRIER_PROXY_CREDENTIAL_FILE %s is world-readable (mode %#o); it holds a password", path, st.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("CCB_CARRIER_PROXY_CREDENTIAL_FILE: %w", err)
	}
	line := ""
	for _, l := range strings.Split(string(data), "\n") {
		if t := strings.TrimSpace(l); t != "" {
			line = t
			break
		}
	}
	user, pass, ok := strings.Cut(line, ":")
	if !ok || user == "" {
		return nil, fmt.Errorf("CCB_CARRIER_PROXY_CREDENTIAL_FILE %s: want one line of the form user:password", path)
	}
	return url.UserPassword(user, pass), nil
}

// loadCarrierClientTLS builds a client TLS config trusting the CA bundle in
// caFile, for dialing a wss:// carrier whose server cert is not chained to a
// system root.
func loadCarrierClientTLS(caFile string) (*tls.Config, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates found in %s", caFile)
	}
	return &tls.Config{RootCAs: pool}, nil
}

// trustFilePath is where the broker keeps the address blocks known to
// authorize: CCB_TRUST_FILE, or htc-ccb-trust.json in $(SPOOL); "" when
// neither is set.
func trustFilePath(cfg interface{ Get(string) (string, bool) }) string {
	if v := configString(cfg, "CCB_TRUST_FILE", ""); v != "" {
		return v
	}
	if spool := configString(cfg, "SPOOL", ""); spool != "" {
		return filepath.Join(spool, ccbserver.TrustFileName)
	}
	return ""
}

// warnTrustFilePreen warns, and reports, when the trust file is in $(SPOOL)
// and VALID_SPOOL_FILES does not name it: condor_preen would delete it.
func warnTrustFilePreen(log *logging.Logger, cfg interface{ Get(string) (string, bool) }, file string) bool {
	spool := configString(cfg, "SPOOL", "")
	if file == "" || spool == "" || filepath.Clean(filepath.Dir(file)) != filepath.Clean(spool) {
		return false
	}
	valid, _ := cfg.Get("VALID_SPOOL_FILES")
	if ccbserver.SpoolFileCovered(valid, filepath.Base(file)) {
		return false
	}
	log.Warn(logging.DestinationGeneral, "the known address blocks are kept in SPOOL, but VALID_SPOOL_FILES does not name the file; condor_preen will delete it",
		"file", file, "fix", "VALID_SPOOL_FILES = $(VALID_SPOOL_FILES) "+filepath.Base(file)+"*")
	return true
}

// configBool reads an HTCondor-style boolean knob, returning def if unset or
// unrecognized.
func configBool(cfg interface{ Get(string) (string, bool) }, key string, def bool) bool {
	v, ok := cfg.Get(key)
	if !ok {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "t", "yes", "y", "1":
		return true
	case "false", "f", "no", "n", "0":
		return false
	}
	return def
}

// configString reads a string knob, returning def if unset or empty.
func configString(cfg interface{ Get(string) (string, bool) }, key, def string) string {
	v, ok := cfg.Get(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	return strings.TrimSpace(v)
}

// configInt reads an integer knob, returning def if unset or unparseable.
func configInt(cfg interface{ Get(string) (string, bool) }, key string, def int) int {
	v, ok := cfg.Get(key)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

// carrierAuthName renders the resolved CCB_CARRIER_AUTH value for logging.
func carrierAuthName(unauthenticated bool) string {
	if unauthenticated {
		return "none"
	}
	return "token"
}

// insideRole resolves this broker's inside-CCB role: the next hops it forwards
// outbound proxy requests to, and the upstreams it registers with for inbound
// tunneling -- the same list, from CCB_OUTBOUND_NEXT_HOP. Both make this broker
// a CCB *client* of the next hops, so the security config is built under
// SEC_CLIENT_*, as an HTCondor daemon's CCB client does. Returns zero values
// when no next hop is configured, which is the ordinary outside-or-standalone
// broker.
func insideRole(d *daemon.Daemon, carrierStdio bool, log *logging.Logger) ([]string, *security.SecurityConfig, *ccbserver.UpstreamConfig, error) {
	v, _ := d.Config().Get("CCB_OUTBOUND_NEXT_HOP")
	hops := ccbserver.SplitNextHops(v)
	for i, h := range hops {
		if h == "stdio" {
			hops[i] = "stdio:"
		}
	}
	if carrierStdio && !slices.Contains(hops, "stdio:") {
		// The flag is sugar for a stdio: entry in the knob, so everything
		// downstream -- upstream registration, outbound forwarding -- is wired
		// exactly as it is for any other carrier.
		hops = append([]string{"stdio:"}, hops...)
	}
	if len(hops) == 0 {
		return nil, nil, nil, nil
	}

	sec, err := htcondor.GetSecurityConfig(d.Config(), ccb.CommandRegister, "CLIENT")
	if err != nil {
		return nil, nil, nil, fmt.Errorf("building next-hop client security config: %w", err)
	}
	sec.RemoteVersion = streamingVersionString
	readyFile, _ := d.Config().Get("CCB_TUNNEL_READY_FILE")
	log.Info(logging.DestinationGeneral, "inside CCB: tunneling through next hop",
		"next_hop", strings.Join(hops, ", "), "ready_file", readyFile)
	return hops, sec, &ccbserver.UpstreamConfig{
		BrokerAddrs: hops,
		Security:    sec,
		ReadyFile:   readyFile,
		// Unset: 10 s over a carrier, 60 s over TCP.
		ReconnectInterval: configSeconds(d.Config(), "CCB_UPSTREAM_RECONNECT_INTERVAL"),
	}, nil
}

// configSeconds reads a knob expressed in seconds. Unset, empty or
// unparseable yields 0, which every caller reads as "use the default" -- a
// typo must not silently become an aggressive value.
func configSeconds(cfg *config.Config, key string) time.Duration {
	v, ok := cfg.Get(key)
	if !ok {
		return 0
	}
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// carrierCommandEnv builds the environment of a cmd: carrier's child process.
//
// Unset, the child inherits the broker's own environment, which is what lets
// ssh find HOME (and so ~/.ssh/config and the known-hosts file), SSH_AUTH_SOCK
// and KRB5CCNAME. CCB_CARRIER_COMMAND_ENV adds to or overrides that with
// NAME=VALUE entries, so a broker running as the condor user can be pointed at
// a specific HOME without changing the daemon's own environment.
func carrierCommandEnv(cfg *config.Config) []string {
	v, ok := cfg.Get("CCB_CARRIER_COMMAND_ENV")
	if !ok || strings.TrimSpace(v) == "" {
		return nil
	}
	env := os.Environ()
	for _, entry := range strings.Fields(v) {
		if !strings.Contains(entry, "=") {
			continue
		}
		env = append(env, entry)
	}
	return env
}

// sshCarrierSettings reads the ssh:// carrier knobs.
//
// There is deliberately no knob that disables host-key verification. A carrier
// hands the whole tunnel to whatever answers the address, so an option to skip
// the check would be an option to hand it to anyone -- and options like that
// get set in a hurry at 2am and never unset.
//
// Host keys stay in known_hosts rather than in the broker's database, even
// though the broker has one. The list is the administrator's decision about
// what a host is, not state the broker owns: it has to be legible to the ssh
// the same administrator will run by hand when a connection fails, and a trust
// anchor must not quietly regenerate itself when the broker's disposable
// session database is lost. CCB_CARRIER_SSH_HOST_KEY carries the same lines
// inline for a broker with no durable filesystem, so config management can
// push one change to a fleet.
func sshCarrierSettings(cfg *config.Config) ccbserver.SSHCarrierConfig {
	return ccbserver.SSHCarrierConfig{
		User:           configString(cfg, "CCB_CARRIER_SSH_USER", ""),
		KnownHosts:     configList(cfg, "CCB_CARRIER_SSH_KNOWN_HOSTS"),
		HostKeys:       configList(cfg, "CCB_CARRIER_SSH_HOST_KEY"),
		IdentityFiles:  configList(cfg, "CCB_CARRIER_SSH_IDENTITY"),
		Agent:          configBool(cfg, "CCB_CARRIER_SSH_AGENT", false),
		ProxyJump:      configList(cfg, "CCB_CARRIER_SSH_PROXY_JUMP"),
		StageBinary:    configString(cfg, "CCB_CARRIER_SSH_STAGE_BINARY", ""),
		StageBinaryDir: configString(cfg, "CCB_CARRIER_SSH_STAGE_BINARY_DIR", ""),
		RemoteDir:      configString(cfg, "CCB_CARRIER_SSH_REMOTE_DIR", ""),
		HelperListen:   configString(cfg, "CCB_CARRIER_SSH_HELPER_LISTEN", ""),
		Command:        configString(cfg, "CCB_CARRIER_SSH_COMMAND", ""),
	}
}

// configList reads a comma-separated setting. Commas rather than spaces
// because a known_hosts line contains spaces, and a path may.
func configList(cfg *config.Config, key string) []string {
	v, ok := cfg.Get(key)
	if !ok {
		return nil
	}
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// runFinishLogin attaches to a broker's operator console and answers whatever
// login it is stuck on.
//
// It waits rather than asking once: attaching is what releases a parked
// carrier, and the carrier then needs a connect or two to get as far as the
// question. Asking once would usually report "nothing waiting" a moment
// before the question appeared.
func runFinishLogin(d *daemon.Daemon, broker string) error {
	sec, err := htcondor.GetSecurityConfig(d.Config(), ccbserver.CommandFinishLogin, "CLIENT")
	if err != nil {
		return fmt.Errorf("building client security config: %w", err)
	}
	sec.RemoteVersion = streamingVersionString

	ctx, cancel := context.WithTimeout(context.Background(), finishLoginTimeout)
	defer cancel()

	fmt.Fprintf(os.Stderr, "Attached to %s; waiting for a login to finish.\n", broker)
	err = ccbserver.WaitForLogin(ctx, broker, sec, finishLoginWait, promptOnTerminal)
	switch {
	case err == nil:
		fmt.Fprintln(os.Stderr, "The broker accepted the answer.")
		return nil
	case errors.Is(err, ccbserver.ErrNoLoginWaiting):
		fmt.Fprintln(os.Stderr, "Nothing was waiting. Any carrier that had parked for want of an operator has been released and will retry.")
		return nil
	default:
		return err
	}
}

const (
	// finishLoginTimeout bounds the whole console session, including the
	// operator's typing.
	finishLoginTimeout = 15 * time.Minute
	// finishLoginWait is how long to keep asking a broker that has nothing
	// waiting yet, while the carrier it just released reconnects.
	finishLoginWait = 90 * time.Second
)

// promptOnTerminal puts the broker's question to whoever is sitting here.
//
// Echo is honoured: a question whose answer is a password or a one-time code
// is read without echoing it. A client that ignored that would print the
// secret into a terminal, a scrollback buffer and very likely a ticket.
func promptOnTerminal(c ccbserver.OperatorChallenge) ([]string, error) {
	fmt.Fprintf(os.Stderr, "\nThe broker is logging in to %s", c.Host)
	if c.User != "" {
		fmt.Fprintf(os.Stderr, " as %s", c.User)
	}
	if c.Carrier != "" {
		fmt.Fprintf(os.Stderr, " for carrier %s", c.Carrier)
	}
	fmt.Fprintln(os.Stderr, ".")
	if c.Instruction != "" {
		fmt.Fprintf(os.Stderr, "%s\n", c.Instruction)
	}

	answers := make([]string, 0, len(c.Questions))
	reader := bufio.NewReader(os.Stdin)
	for _, q := range c.Questions {
		fmt.Fprintf(os.Stderr, "%s ", q.Prompt)
		if q.Echo {
			line, err := reader.ReadString('\n')
			if err != nil {
				return nil, fmt.Errorf("reading the answer: %w", err)
			}
			answers = append(answers, strings.TrimRight(line, "\r\n"))
			continue
		}
		secret, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return nil, fmt.Errorf("reading the answer: %w", err)
		}
		answers = append(answers, string(secret))
	}
	return answers, nil
}

// advertisedAddress decides what goes inside the CCB contacts this broker
// hands out -- the "<public>#<id>" an external peer dials.
//
// The flag wins. Then the command socket: behind the shared port, its
// shared-port sinful (host:port?sock=ID); otherwise its TCP address, with a
// wildcard host replaced as a DaemonCore daemon does
// (daemon.ListenerAddress). An explicit -listen bound beside the command
// socket is served but not advertised.
func advertisedAddress(d *daemon.Daemon, cs commandSocket, flagValue string, log *logging.Logger) (string, error) {
	pub, err := commandAddress(d, cs, flagValue, log)
	if err != nil {
		return "", err
	}
	if cs.extra != nil {
		log.Info(logging.DestinationGeneral, "serving on the -listen port as well; CCB contacts name the advertised address",
			"advertised", pub, "listen", cs.extra.Addr().String())
	}
	return pub, nil
}

// commandAddress is advertisedAddress's choice of address.
func commandAddress(d *daemon.Daemon, cs commandSocket, flagValue string, log *logging.Logger) (string, error) {
	if flagValue != "" {
		// Behind the shared port, an address naming no id, or another one,
		// reaches some other daemon -- unless it is a plain address of the
		// -listen port served beside the endpoint.
		if cs.sharedPortID != "" {
			if info, err := addresses.ParseSinful(flagValue); err == nil && info.SharedPortID != cs.sharedPortID && !namesListenPort(info, cs.extra) {
				log.Warn(logging.DestinationGeneral,
					"-public does not name this broker's shared-port id; peers dialing it reach another daemon behind condor_shared_port",
					"public", flagValue, "public_sock", info.SharedPortID, "sock", cs.sharedPortID)
			}
		}
		return flagValue, nil
	}
	if cs.sharedPortID != "" {
		sinful := cs.advertised
		if sinful == "" {
			s, ok := d.AdvertisedSinful()
			if !ok {
				return "", fmt.Errorf("running behind shared port but could not derive an advertised address; pass -public <host:port?sock=name>")
			}
			sinful = s
		}
		log.Info(logging.DestinationGeneral, "advertising shared-port CCB contact",
			"address", sinful, "sock", cs.sharedPortID)
		return sinful, nil
	}
	return tcpAddress(d, cs.ln, log), nil
}

// namesListenPort reports whether info is a plain address (no shared-port
// id) whose port is extra's, the -listen bind.
func namesListenPort(info addresses.SinfulInfo, extra net.Listener) bool {
	if extra == nil || info.SharedPortID != "" {
		return false
	}
	tcp, ok := extra.Addr().(*net.TCPAddr)
	return ok && info.Port == strconv.Itoa(tcp.Port)
}

// tcpAddress is the address peers dial to reach ln, a TCP socket; a wildcard
// host is replaced by the host's address. If none is known the wildcard
// stays, with a warning.
func tcpAddress(d *daemon.Daemon, ln net.Listener, log *logging.Logger) string {
	pub := d.ListenerAddress(ln)
	host := pub
	if h, _, err := net.SplitHostPort(strings.SplitN(pub, "?", 2)[0]); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		log.Warn(logging.DestinationGeneral,
			"advertising a wildcard CCB address; external peers cannot dial it -- pass -public <routable-host:port>",
			"address", pub)
	}
	return pub
}

// flagWasSet reports whether a flag was given on the command line, as opposed
// to carrying its default. flag.Visit walks only what was set.
func flagWasSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// runCarrierSplice is the splice-helper role inside the full binary.
//
// It is byte-for-byte the same job as cmd/htc-ccb-splice, and exists so that a
// broker staging over SSH has something to send when no htc-ccb-splice build
// is available for the far host -- including the broker's own platform, where
// it can stage the binary it is already running. The helper build is still
// preferred: this one is 6.59 MiB gzipped against its 1.43 MiB, and that
// difference crosses the network on every host that has not seen it.
func runCarrierSplice(listen string) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("stdin is a terminal, so there is no carrier to the outside CCB; " +
			"-carrier-splice is started by an outside broker over a transport that gives it a pipe, " +
			"typically `ssh host htc-ccb -carrier-splice`, and is not run interactively")
	}
	pipe, err := cmdcarrier.Stdio(log)
	if err != nil {
		return err
	}
	h, err := splice.Start(splice.Config{Listen: listen, Pipe: pipe, Log: log})
	if err != nil {
		return err
	}
	defer func() { _ = h.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := h.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	log.Info("shutting down")
	return nil
}
