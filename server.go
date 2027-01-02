// Package ccbserver implements a standalone HTCondor Condor Connection Broker
// (CCB) server in Go. It is wire-compatible with the C++ CCB protocol for
// registration (CCB_REGISTER), connection requests (CCB_REQUEST) and the
// reverse-connect hello (CCB_REVERSE_CONNECT), and additionally supports a
// streaming/proxy mode for private-to-private connections.
package ccbserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/addresses"
	cedaraudit "github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/cedar/stream"
	"github.com/htcondor/golang-htcondor/audit"

	"github.com/bbockelm/golang-ccb/asn"
	"github.com/bbockelm/golang-ccb/internal/seldom"
	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wtcarrier"
)

// Config configures a CCB Server.
type Config struct {
	// PublicAddress is the broker's externally reachable address ("host:port",
	// no angle brackets). It is used to build CCB contact strings
	// ("<PublicAddress>#<id>") and as the proxy rendezvous address. Required.
	PublicAddress string

	// Security is the server-side security config for CCB sessions. The
	// session may be encrypted: a relayed connection is spliced as raw sockets
	// after the broker's reply, so its crypto never reaches the relayed bytes,
	// and the real peers run their own end-to-end CEDAR security. Required.
	Security *security.SecurityConfig

	// RequestTimeout bounds how long a pending request waits for the target to
	// respond / reverse-connect (default 60s).
	RequestTimeout time.Duration

	// TargetIdleTimeout reaps a registered target that sends nothing (not even a
	// heartbeat) for this long -- detecting a silently-dead target (e.g. a network
	// partition with no TCP RST), the equivalent of the C++ CCB's polling reap.
	// It should be a few times the targets' CCB_HEARTBEAT_INTERVAL. Default 3600s
	// (3x the 1200s heartbeat default); set negative to disable.
	TargetIdleTimeout time.Duration

	// Authorizer, if set, enforces HTCondor ALLOW_/DENY_ authorization per
	// command (CCB_REGISTER -> DAEMON/ADVERTISE_*, CCB_REQUEST -> READ),
	// matching the collector's CCB. It reports whether user (the peer's full
	// user@domain identity, or "unauthenticated@unmapped" for a peer that did
	// not authenticate), connecting from peerAddr, holds the authorization
	// level perm. It is consulted for every command, so a policy that changes
	// while the server runs (a reconfig, an authorization hole) applies to the
	// next one; a daemon passes (*daemon.Authz).Authorize. If nil, all peers
	// are authorized (the authentication policy in Security still applies).
	Authorizer func(perm, peerAddr, user string) bool

	// ReconnectStore, if set, persists reconnect records so a target keeps its
	// CCBID (and advertised sinful) across connection drops and broker
	// restarts. If nil, reconnect state lives only for the process lifetime.
	ReconnectStore ReconnectStore

	// ReconnectAllowAnyIP permits a target to reclaim its CCBID from a
	// different peer IP than it originally registered from (mirrors
	// CCB_RECONNECT_ALLOWED_FROM_ANY_IP). Default false: the peer IP must match.
	ReconnectAllowAnyIP bool

	// ReconnectTTL bounds how long a reconnect record is retained after its
	// target last disconnected before being swept (default 24h). Records for
	// currently-connected targets are never swept.
	ReconnectTTL time.Duration

	// OutboundProxy enables the CCB_PROXY_CONNECT handler (CCB tunneling's
	// outbound mode): an authenticated DAEMON-authorized requester asks this
	// broker to dial a target on its behalf and splice. Default false -- an
	// outbound proxy for anyone is an open-relay/SSRF risk, so it is opt-in and
	// bounded by OutboundTargetAllowlist. Mirrors config CCB_OUTBOUND_PROXY.
	OutboundProxy bool

	// OutboundTargetAllowlist bounds which targets an outbound proxy may dial
	// (host, CIDR, or "*"-glob patterns matched against the target host).
	// An empty list permits every target but loopback and link-local ones,
	// which are refused whatever the list says. Mirrors
	// config CCB_OUTBOUND_TARGET_ALLOWLIST. Enforced by the broker that performs
	// the actual TCP dial (the exit); a next-hop forwarder defers egress control
	// to the exit. Only meaningful with OutboundProxy.
	OutboundTargetAllowlist []string

	// VPNExit has this broker dial the flows of jobs on the networks of
	// other brokers' VPNs (jobexit.go), which reach it as CCB_PROXY_CONNECTs.
	// Those go by VPNTargetAllowlist, not OutboundTargetAllowlist. It needs
	// OutboundProxy. Mirrors config CCB_VPN_EXIT.
	VPNExit bool

	// VPNAuthorizer reports whether the peer at peerAddr, authenticated as user,
	// may send jobs' traffic to this broker, to dial or to forward, on top of
	// what Authorizer lets it do. Nil lets nobody. Mirrors config CCB_VPN_ALLOW
	// and CCB_VPN_DENY.
	VPNAuthorizer func(peerAddr, user string) bool

	// VPNTargetAllowlist is where jobs may connect. Empty is every public
	// address. An address that is not public needs an entry of its own: see
	// jobExitPolicy. Mirrors config CCB_VPN_TARGET_ALLOWLIST.
	VPNTargetAllowlist []netip.Prefix

	// VPNTargetDenylist is where jobs may not connect, whatever
	// VPNTargetAllowlist says. Mirrors config CCB_VPN_TARGET_DENYLIST.
	VPNTargetDenylist []netip.Prefix

	// VPNBlockedPorts are ports jobs may not connect to over TCP or UDP, at
	// any address. Nil is DefaultVPNBlockedPorts; to block none, make it
	// empty and not nil. Mirrors config CCB_VPN_BLOCKED_PORTS.
	VPNBlockedPorts []uint16

	// VPNOwnCarrier gives jobs' traffic a carrier of its own to each next hop
	// that is a wss://, ws://, https:// or tcp:// one, opened when the first of
	// their flows needs it. Otherwise it shares the carrier of the broker's other
	// connections. Mirrors config CCB_VPN_OWN_TUNNEL.
	VPNOwnCarrier bool

	// JobProxy, if set, serves the jobs on this host a SOCKS5 and HTTP CONNECT
	// proxy whose connections leave through the exit (docs/JOB_PROXY.md).
	JobProxy *JobProxyConfig

	// JobProxyExit has this broker dial job proxies' connections, for the
	// senders VPNAuthorizer lets in. It needs OutboundProxy. Mirrors config
	// CCB_JOB_PROXY_EXIT.
	JobProxyExit bool

	// JobProxyTargetAllowlist is where job proxies' connections may go when
	// JobProxyExit is set. Empty is every destination but loopback,
	// link-local, multicast and cloud metadata addresses and this broker's
	// own. Their addresses are also subject to VPNTargetDenylist and
	// VPNBlockedPorts. Mirrors config CCB_JOB_PROXY_TARGET_ALLOWLIST.
	JobProxyTargetAllowlist []JobProxyTarget

	// JobProxyWildcardPrivate lets *.DOMAIN entries of
	// JobProxyTargetAllowlist reach addresses that are not public. Mirrors
	// config CCB_JOB_PROXY_WILDCARD_PRIVATE.
	JobProxyWildcardPrivate bool

	// JobProxyMaxStreamsPerPipe caps the job proxy connections one carrier
	// pipe, or one peer not on a carrier, has open at this exit. Zero is
	// no cap. Mirrors config CCB_JOB_PROXY_MAX_STREAMS_PER_PIPE.
	JobProxyMaxStreamsPerPipe int

	// OutboundNextHop, if set, makes this an "inside" CCB: instead of dialing an
	// outbound target directly, it forwards the CCB_PROXY_CONNECT to this next-hop
	// CCB broker (a Sinful) and splices the resulting pipe -- the recursive
	// two-CCB tunnel (§4.3). Empty ⇒ this is an exit CCB that dials directly.
	// Mirrors config CCB_OUTBOUND_NEXT_HOP. Only meaningful with OutboundProxy.
	OutboundNextHop string

	// OutboundNextHops lists next-hop CCBs for an inside CCB with several
	// outside brokers; OutboundNextHop, if set, is appended. A request goes to
	// the first hop, in this order, whose upstream registration (Upstream) is
	// up and that has not failed in the last 30 seconds. The next hop is
	// tried alongside it when it fails or has not answered within 2 seconds;
	// the first to connect is used. RequestTimeout bounds the whole request.
	OutboundNextHops []string

	// outboundHopStagger overrides defaultHopStagger (tests).
	outboundHopStagger time.Duration

	// OutboundNextHopSecurity authenticates this broker (as a CCB client, at
	// DAEMON) to every next hop. Required when a next hop is set.
	OutboundNextHopSecurity *security.SecurityConfig

	// OutboundTTL bounds the outbound-proxy hop count. It is the fallback applied
	// to a CCB_PROXY_CONNECT that carries no CCBTTL (i.e. from an originator that
	// did not set one). Each forwarding broker decrements and refuses at 0. <= 0 ⇒
	// default 8. Mirrors config CCB_OUTBOUND_TTL.
	OutboundTTL int

	// Upstream, if set, makes this an "inside" CCB for INBOUND tunneling: it
	// registers with the upstream (outside) CCB and feeds the reverse-connected
	// sockets that broker forwards down into its own command server, so a client
	// can rendezvous a local registrant through the upstream (recursive streaming
	// proxy, §4.4). It also stamps its derived tunnel contact
	// (<upstream>#<assigned-id>) as the broker in the contacts it hands local
	// registrants, so their advertised sinfuls nest. Independent of OutboundNextHop
	// (the outbound path); a full inside CCB typically points both at the same
	// upstream broker.
	Upstream *UpstreamConfig

	// CarrierListen, if set, makes this (outside) CCB accept inside CCBs arriving
	// over a non-TCP carrier instead of (or in addition to) TCP. It is a carrier
	// address, e.g. "fs:/gpfs/pool/ccb-tunnel" (filesystem) or
	// "wss://host:port/ccb/tunnel" (WebSocket over TLS). Each inside CCB that
	// dials the carrier becomes one yamux-multiplexed pipe whose streams are
	// served by the same command loop as TCP connections. See docs/TRANSPORTS.md.
	// Empty ⇒ TCP only.
	CarrierListen string

	// CarrierInner, if set, is the already-bound listener to serve a ws:// or
	// wss:// carrier on, instead of binding the address in CarrierListen.
	//
	// htc-ccb binds it before dropping privileges, so the carrier can listen
	// on port 443. Tests bind it first so the port cannot be taken between
	// choosing it and serving it.
	CarrierInner net.Listener

	// CarrierTLS is the server TLS config for a wss:// CarrierListen (required for
	// wss). Ignored for fs: and ws://.
	CarrierTLS *tls.Config

	// CarrierWebTransport also serves the WebTransport carrier, over UDP at
	// the address and path of a wss:// (or https://) CarrierListen, with its
	// certificate, its credential and its limits. Off by default. Mirrors
	// config CCB_CARRIER_WEBTRANSPORT.
	CarrierWebTransport bool

	// CarrierWebTransportConn, if set, is the already-bound UDP socket to
	// serve it on, as CarrierInner is the TCP listener.
	CarrierWebTransportConn net.PacketConn

	// CarrierWebTransportMaxStreams is how many streams a peer may have open
	// at once over a WebTransport carrier, on either side. 0 uses
	// wtcarrier.DefaultMaxStreams. Mirrors config
	// CCB_CARRIER_WEBTRANSPORT_MAX_STREAMS.
	CarrierWebTransportMaxStreams int

	// CarrierTokenVerify validates an inside CCB's bearer token for a WebSocket
	// CarrierListen and returns an identity for logging. Required for ws/wss
	// unless CarrierUnauthenticated is set. BearerTokenVerifier, IDTokenVerifier
	// and SciTokenVerifier build one from a SecurityConfig.
	CarrierTokenVerify func(ctx context.Context, token string) (identity string, err error)

	// CarrierUnauthenticated serves (and dials) a WebSocket carrier with no
	// bearer token.
	//
	// A token in the upgrade header is read by any TLS-intercepting proxy on
	// the path, handing it a reusable pool credential. It buys nothing in
	// return: the identity it proves is discarded, and the CEDAR handshake on
	// the first command proves the same identity by possession -- without
	// putting the credential on the wire -- and is what every authorization
	// decision actually consults. Default false, so existing deployments are
	// unaffected.
	CarrierUnauthenticated bool

	// CarrierMaxSessions caps concurrently-held WebSocket carrier pipes (one per
	// inside CCB). <= 0 ⇒ wscarrier.DefaultMaxSessions.
	CarrierMaxSessions int

	// CarrierHTTPSMaxSessions caps the HTTPS carrier sessions held at once,
	// within CarrierMaxSessions. <= 0 ⇒ httpcarrier.DefaultMaxSessions.
	CarrierHTTPSMaxSessions int

	// CarrierMaxUnauthorized caps the WebSocket and HTTPS carrier pipes whose
	// peers are not yet authorized, when serving without a token. <= 0 ⇒
	// wscarrier.UnauthorizedLimit(CarrierMaxSessions).
	CarrierMaxUnauthorized int

	// CarrierHTTPSAuthorizedBytes is what HTTPS carrier sessions whose peers
	// are authorized may hold together in their buffers before the windows
	// they advertise shrink (httpcarrier.ServerConfig.AuthorizedBudget). 0
	// means httpcarrier.DefaultAuthorizedBudget; negative turns it off.
	CarrierHTTPSAuthorizedBytes int64

	// CarrierMaxPerSource caps concurrent carrier pipes from one peer address.
	// 0 disables it, the default: where a site intercepts TLS every node
	// arrives from the proxy's one address, so this limit would fall on the
	// source that must not be limited.
	CarrierMaxPerSource int

	// CarrierPipeProbation closes a carrier pipe that opens no logical
	// connection within the interval. <= 0 ⇒ carrier.DefaultFirstStreamTimeout;
	// negative via CarrierPipeProbationOff disables it.
	CarrierPipeProbation time.Duration

	// CarrierPipeProbationOff disables the probation timer outright.
	CarrierPipeProbationOff bool

	// CarrierPipeFirstBytes closes a WebSocket or HTTPS carrier pipe whose
	// peer is not authorized on arrival unless the broker reads the first
	// bytes of a command over it within the interval. <= 0 ⇒
	// carrier.DefaultFirstBytesTimeout; CarrierPipeFirstBytesOff disables it.
	CarrierPipeFirstBytes time.Duration

	// CarrierPipeFirstBytesOff disables the first-bytes deadline outright.
	CarrierPipeFirstBytesOff bool

	// CarrierMaxUnauthorizedStreams caps the streams a WebSocket or HTTPS
	// carrier pipe whose peer is not yet authorized may hold open at once.
	// <= 0 ⇒ carrier.DefaultUnauthorizedStreams; CarrierMaxUnauthorizedStreamsOff
	// removes the cap.
	CarrierMaxUnauthorizedStreams    int
	CarrierMaxUnauthorizedStreamsOff bool

	// CarrierMaxUnauthorizedPerSource caps the WebSocket and HTTPS carrier
	// pipes from one source (an address masked to its class's source prefix)
	// whose peers are not yet authorized. 0 disables it, the default.
	CarrierMaxUnauthorizedPerSource int

	// CarrierClientTLS is the client TLS config used when THIS (inside) CCB dials
	// a wss:// upstream/next-hop (CA roots, etc.).
	CarrierClientTLS *tls.Config

	// CarrierToken is the static bearer token this (inside) CCB presents when
	// dialing a WebSocket carrier. If empty, CarrierTokenSource is used.
	CarrierToken string

	// CarrierTokenSource supplies the bearer token when dialing a WebSocket
	// carrier and CarrierToken is empty (e.g. HTCondor token discovery, re-read
	// per dial so a rotated credential is picked up).
	CarrierTokenSource func(ctx context.Context) (token string, err error)

	// CarrierKeepalive is how often an idle carrier sends a keepalive. It is
	// what stops a site proxy reclaiming a quiet tunnel as idle, so it must be
	// shorter than the shortest idle timeout on the path. 0 uses
	// carrier.DefaultKeepalive. Mirrors config CCB_CARRIER_KEEPALIVE.
	CarrierKeepalive time.Duration

	// CarrierProxy selects the HTTP proxy this (inside) CCB reaches a WebSocket
	// carrier through, in the form http.Transport.Proxy takes. Nil honours
	// HTTPS_PROXY / NO_PROXY from the environment; wscarrier.NoProxy forces a
	// direct dial. A proxied carrier must be wss:// (CONNECT). Mirrors config
	// CCB_CARRIER_PROXY.
	CarrierProxy func(*http.Request) (*url.URL, error)

	// CarrierFallback lets a wss:// (or ws://) carrier whose upgrade fails in
	// the path -- answered by something other than the broker, or reset once
	// sent -- fall back to the HTTPS request/response carrier at the same URL.
	// Off by default. Mirrors config CCB_CARRIER_FALLBACK = https.
	CarrierFallback bool

	// CarrierWebTransportOnly keeps a wts:// carrier from falling back to the
	// WebSocket at the same address, which it does by default. CarrierFallback
	// lets that WebSocket fall back to HTTPS in turn. Mirrors config
	// CCB_CARRIER_FALLBACK = none.
	CarrierWebTransportOnly bool

	// CarrierPollHold is how long the HTTPS carrier asks the far broker to hold
	// a poll with nothing to return. 0 uses httpcarrier.DefaultHold. Mirrors
	// config CCB_CARRIER_POLL_HOLD.
	CarrierPollHold time.Duration
	// CarrierCommandEnv is the environment of a cmd: carrier's child process.
	// Nil inherits the broker's own, which is what lets ssh find HOME (for
	// ~/.ssh/config), SSH_AUTH_SOCK and KRB5CCNAME. Mirrors config
	// CCB_CARRIER_COMMAND_ENV.
	CarrierCommandEnv []string

	// CarrierCommandDir is the working directory of a cmd: carrier's child
	// process; empty means the broker's own. Mirrors config
	// CCB_CARRIER_COMMAND_DIR.
	CarrierCommandDir string

	// CarrierCommandGrace is how long a closing cmd: carrier waits after
	// SIGTERM before SIGKILL. 0 uses cmdcarrier.DefaultTerminateGrace. Mirrors
	// config CCB_CARRIER_COMMAND_GRACE.
	CarrierCommandGrace time.Duration

	// CarrierSSH configures an ssh:// carrier: the broker opens the SSH
	// session itself rather than running the system ssh. Mirrors the
	// CCB_CARRIER_SSH_* knobs.
	CarrierSSH SSHCarrierConfig

	// OperatorWait is how long an attached administrator waits for the broker
	// to reach the point of asking something. 0 uses DefaultOperatorWait.
	OperatorWait time.Duration

	// CarrierPipe, if set, is an already-established byte pipe to use for a
	// "stdio:" carrier instead of claiming this process's descriptors here. The
	// daemon claims them before it starts logging, because a single line
	// written to stdout in between would corrupt the carrier.
	CarrierPipe net.Conn

	// CarrierRetryInitial and CarrierRetryMax bound how fast an outside broker
	// retries a carrier whose pipe it obtains by reaching out (a cmd: carrier
	// in CarrierListen). 0 uses carrier.DefaultBackoff. Mirrors config
	// CCB_CARRIER_RETRY_INITIAL and CCB_CARRIER_RETRY_MAX.
	CarrierRetryInitial time.Duration
	CarrierRetryMax     time.Duration

	// DialControl, if set, is installed as net.Dialer.Control on the TCP dials
	// this broker makes to addresses a remote party chose: the reverse connects
	// an inside CCB makes for requests forwarded through its Upstream
	// registration (the requester names the address), and an exit CCB's
	// outbound proxy dials. It sees the resolved "ip:port"; returning an error
	// fails that dial. RefuseLocalAddresses is a ready-made policy. The
	// outbound proxy refuses local addresses whether or not this is set.
	DialControl func(network, address string, c syscall.RawConn) error

	// Limits is the rate-limit policy: how often each source network may
	// connect, register, request and proxy, how much it may hold at once, and
	// how much bandwidth relayed connections may use. The zero value limits
	// nothing; the htc-ccb daemon starts from DefaultLimits. SetLimits
	// replaces it while the server runs.
	Limits Limits

	// LockoutJournal, if set, records each source lockout (app.ccb.lockout.*
	// application events), each address block becoming known or ceasing to
	// be (app.ccb.trust.*), and summaries of refusals by the admission
	// priorities (app.ccb.admission.limited). A daemon passes its audit
	// journal; a nil *audit.Journal records nothing.
	LockoutJournal audit.AppRecorder

	// TrustFile, if set, is where the address blocks known to authorize are
	// kept across restarts (trust.go): read at startup, and replaced
	// atomically as they change. htc-ccb uses $(SPOOL)/htc-ccb-trust.json.
	// Empty keeps them for the process's lifetime only.
	TrustFile string

	// AuditJournal, if set, records the registrations and requests
	// AuditEvents selects (app.ccb.register and app.ccb.request
	// application events), one record each when it is answered or refused.
	// A daemon passes its audit journal.
	AuditJournal audit.AppRecorder

	// AuditEvents selects what AuditJournal records. The zero value records
	// nothing. SetAuditEvents changes it while the server runs.
	AuditEvents AuditEvents

	// StatsWindow and StatsQuantum set the window the Recent* statistics
	// cover and the step it advances in (HTCondor's STATISTICS_WINDOW_SECONDS
	// and STATISTICS_WINDOW_QUANTUM). Zero uses DefaultStatsWindow and
	// DefaultStatsQuantum.
	StatsWindow  time.Duration
	StatsQuantum time.Duration

	// Tracing, if set, is called at the broker's span points (see trace.go).
	// Nil traces nothing. Its Command hook is installed on the command server
	// New creates; a host calling RegisterOn installs its own.
	Tracing *Tracing

	// Logger is used for operational logging (default slog.Default()).
	Logger *slog.Logger

	// anyIdentityVouches, for tests, lets a registration or an authorized
	// carrier pipe vouch for its source whatever identity authenticated,
	// or none: the test harness has no real credentials.
	anyIdentityVouches bool

	// asnHooks replace the ASN downloader's HTTP client and randomness in
	// tests.
	asnHooks *asnDownloadHooks
}

// SSHCarrierConfig configures an ssh:// carrier.
//
// There is deliberately no way to skip host-key verification: a carrier that
// cannot verify the host it hands the tunnel to would give it to whoever
// answered on that address.
type SSHCarrierConfig struct {
	// User is the login name when the address does not carry one.
	User string
	// KnownHosts are the files to verify the server's host key against.
	// Required, unless HostKeys supplies the same material inline.
	KnownHosts []string
	// HostKeys are known_hosts lines given directly, for a broker with no
	// durable filesystem to keep a file on. Still the operator declaring what
	// the host is: there is no trust-on-first-use anywhere here.
	HostKeys []string
	// IdentityFiles are private keys to offer, in order.
	IdentityFiles []string
	// Agent consults SSH_AUTH_SOCK.
	Agent bool

	// ProxyJump is a chain of hosts to reach the destination through, nearest
	// first, as ssh -J takes them. Every hop is verified against the same
	// host-key policy as the destination.
	ProxyJump []string

	// StageBinary is a local htc-ccb to put on the far host if it is not
	// already there, after which the carrier runs the staged copy. This is the
	// zero-touch install: with it, a cluster needs nothing in advance.
	StageBinary string
	// StageBinaryDir is a directory of per-platform builds named
	// htc-ccb-<os>-<arch>. Used when StageBinary is empty, so one broker can
	// stage onto an amd64 login node and an arm64 one from one configuration.
	//
	// With neither set, a build compiled into this binary is staged if there
	// is one for the far host's platform. Only an htc-ccb built with the
	// `embedremote` tag carries any; an ordinary one does not, and says so.
	StageBinaryDir string
	// RemoteDir is where a staged binary goes; empty uses the package default
	// under the login account.
	RemoteDir string

	// HelperListen is the address the staged splice helper accepts local
	// connections on -- what daemons on the far host name as their CCB.
	// Empty leaves the helper's own default.
	//
	// There is no configuration to stage alongside the helper: it reads none,
	// authenticates nobody and holds no credentials, so the authorization
	// boundary stays at this broker.
	HelperListen string

	// Command overrides what runs on the far host. With StageBinary set it is
	// derived from where the binary landed, which is what an operator usually
	// wants; this is for a site that installs the binary its own way.
	Command string
}

// UpstreamConfig configures an inside CCB's registration with its upstream
// (outside) CCB for inbound tunneling.
type UpstreamConfig struct {
	// BrokerAddr is the upstream CCB's address ("host:port"). Required unless
	// BrokerAddrs is set; if both are set it is appended to BrokerAddrs.
	BrokerAddr string

	// BrokerAddrs lists several upstream CCBs. The inside CCB registers with
	// every one, each with its own registration, heartbeat and reconnect loop,
	// and the contact it hands a local registrant lists one nested contact per
	// upstream.
	BrokerAddrs []string

	// SettleTime bounds how long WaitTunnelReady waits for the remaining
	// upstreams once the first has registered. 0 means 10 seconds.
	SettleTime time.Duration
	// Security authenticates the registration (as a CCB client) to the upstream.
	// Required.
	Security *security.SecurityConfig
	// HeartbeatInterval is the upstream registration heartbeat (default 1200s).
	HeartbeatInterval time.Duration

	// ReconnectInterval bounds the jittered wait before re-registering with an
	// upstream after its registration drops. 0 means 10s for an upstream
	// reached over a carrier and cedar's default, 60s, for one over TCP.
	ReconnectInterval time.Duration

	// ReadyFile, if set, is written with this inside CCB's derived tunnel
	// contacts (space-separated, one per upstream) once WaitTunnelReady would
	// return, and rewritten whenever they change -- the readiness barrier a
	// local master waits on before injecting the child daemons' CCB_ADDRESS
	// (Model 1, CCB_TUNNEL_READY_FILE in §7). Written atomically (temp +
	// rename).
	ReadyFile string
}

// Server is a CCB broker.
type Server struct {
	cfg      Config
	log      *slog.Logger
	results  *resultLog
	srv      *cedarserver.Server
	outbound outboundTransport // how an outbound proxy reaches a target (direct dial or next-hop CCB)

	jobNet      atomic.Pointer[JobNetwork] // set once this broker serves jobs a network
	jobsRefused seldom.Log                 // requests that mayCarryJobs refused
	jobExit     jobExitPolicy              // where the jobs this broker dials for may connect

	jobProxy      *jobProxy       // the job proxy, if this broker serves one
	jobProxyExit  *jobProxyPolicy // where job proxies' connections may go, if this broker carries them
	jobProxyPipes jobProxyPipes   // job proxy connections open per pipe at this exit

	mu         sync.Mutex
	nextID     uint64
	nextReq    uint64
	targets    map[uint64]*target          // ccbid -> live registered target
	reconnects map[uint64]*ReconnectRecord // ccbid -> reconnect credentials (survive disconnect)
	requests   map[uint64]*request         // requestID -> pending standard request
	proxies    map[string]*proxySession    // connectID -> pending proxy session
	carriers   carrierSet                  // live carrier ids (see carrier_target.go)

	limits *limiter // rate limits and caps (see limiter.go)
	// pipes admits the HTTP carrier listener's pipes (carrier_admission.go).
	pipes *pipeAdmitter
	// httpsCarrier is the HTTPS carrier mounted on the carrier listener, once
	// it is, for its statistics.
	httpsCarrier atomic.Pointer[httpcarrier.Server]
	// knownLogged is when the known ASNs were last logged.
	knownLogged atomic.Int64
	// afterRegisterReply, if set, runs once a registration has been
	// answered. For tests.
	afterRegisterReply func()

	stats *brokerStats // published by PublishStats (see stats.go)
	// activity is what each address has been doing, the limiter's (activity.go).
	activity *activity

	// What Config.AuditJournal records (see audit_events.go).
	auditRegistrations atomic.Bool
	auditRequests      atomic.Bool
	auditJobFlows      atomic.Bool

	// setLimits serializes SetLimits, so the policy and the per-target
	// limits derived from it always come from the same reconfig.
	setLimits sync.Mutex

	// asn loads Limits.ASNFiles, keeping the last table that loaded;
	// asnFailures counts the loads that failed.
	asn         *ASNLoader
	asnFailures atomic.Int64

	// configured is the policy as last configured, before its prefix-to-AS
	// table was filled in: what a reload after a download builds from.
	// Guarded by setLimits.
	configured Limits
	// The ASN downloads (package asn). asnDL downloads what asnDLCfg
	// asks for, nil when it asks for nothing; asnDLStop stops it once it
	// has started; asnBG is the context StartBackground was given, nil
	// before. asnReload runs the reloads that follow a download. All but
	// asnDL are guarded by setLimits.
	asnDL     atomic.Pointer[asn.Downloader]
	asnDLCfg  ASNDownload
	asnDLStop func()
	asnBG     context.Context
	asnReload *asnReloader
	// asnOrgs loads the AS organizations file the downloads keep;
	// asnOrgFailures counts the loads that failed. The table in use is
	// limits.rep.orgs.
	asnOrgs        asn.OrgLoader
	asnOrgFailures atomic.Int64

	// Inbound tunneling (Config.Upstream). hops holds one registration per
	// upstream (upstream.go). tunnelContacts are this inside CCB's own contacts
	// via its upstreams ("<outside>#<id>"), the broker prefixes stamped into
	// local registrants' contacts so they nest; empty until an upstream
	// registration completes. tunnelReady is closed once every upstream has
	// registered, or Upstream.SettleTime after the first did.
	hops            []*upstreamHop
	tunnelMu        sync.Mutex // serializes publishing tunnelContacts
	tunnelContacts  atomic.Pointer[[]string]
	tunnelReady     chan struct{}
	tunnelReadyOnce sync.Once
	settleOnce      sync.Once

	// hopCarriers are this inside CCB's non-TCP links to its outside CCBs, one
	// per distinct carrier address among the next hops and upstreams (see
	// carrier.go). A carrier's dial hook backs both the upstream registration
	// and the outbound forwarding for its hop. carrier is the first of them,
	// or nil when no hop is a carrier.
	hopCarriers []*carrierClient
	carrier     *carrierClient
	// jobCarriers are the second carriers of hopCarriers, for jobs' traffic
	// alone (Config.VPNOwnCarrier).
	jobCarriers []*carrierClient

	// webTransport serves the WebTransport carrier; nil when it is off.
	webTransport atomic.Pointer[wtcarrier.Server]

	// console rendezvouses a carrier that needs a person with an administrator
	// who has attached to finish the login.
	console *operatorConsole

	// gate holds CarrierListen attempts that failed for a reason only a
	// person can clear. Each next-hop carrier has a gate of its own; the
	// console releases them all.
	gate *carrier.HumanGate

	// carrierExhausted is closed when this broker's carrier can never be
	// re-established -- a stdio carrier whose parent has gone away. The daemon
	// watches it and shuts down, because nothing can reach this broker again.
	carrierExhausted     chan struct{}
	carrierExhaustedOnce sync.Once

	bgOnce    sync.Once // StartBackground
	bgStarted atomic.Bool
}

// target is a registered daemon holding a persistent connection.
type target struct {
	id      uint64
	name    string
	cookie  string
	stream  *stream.Stream
	conn    net.Conn
	writeMu sync.Mutex

	// carrierID is the carrier this target registered over, or 0 for an
	// ordinary target that reached us directly. A carrier-attached target
	// advertises a nested contact and can only ever be reached by proxy; see
	// carrier_target.go.
	carrierID uint64

	// ep is the target as the rate limits see it; lim holds the limits on
	// requests to it, replaced when the policy changes; pending counts the
	// requests forwarded to it that it has not yet answered.
	ep      endpoint
	lim     atomic.Pointer[targetLimits]
	pending atomic.Int64

	// registeredAt is when the target registered, and lastHeard when it last
	// sent anything (UnixNano), for the request traces' view of how healthy
	// the registration a request is forwarded down looks.
	registeredAt time.Time
	lastHeard    atomic.Int64
}

func (t *target) write(ctx context.Context, ad *classad.ClassAd) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return ccb.WriteControlAd(ctx, t.stream, ad)
}

// request is a pending standard-mode request awaiting the target's result.
type request struct {
	id        uint64
	connectID string
	replyCh   chan replyResult
}

type replyResult struct {
	success bool
	errMsg  string
}

func (c *Config) check() error {
	switch {
	case c.PublicAddress == "":
		return fmt.Errorf("ccbserver: PublicAddress is required")
	case c.Security == nil:
		return fmt.Errorf("ccbserver: Security is required")
	case c.VPNExit && !c.OutboundProxy:
		return fmt.Errorf("ccbserver: VPNExit needs OutboundProxy")
	case c.JobProxyExit && !c.OutboundProxy:
		return fmt.Errorf("ccbserver: JobProxyExit needs OutboundProxy")
	case len(c.JobProxyTargetAllowlist) > 0 && !c.JobProxyExit:
		return fmt.Errorf("ccbserver: JobProxyTargetAllowlist needs JobProxyExit")
	}
	return nil
}

// New creates a CCB Server.
func New(cfg Config) (*Server, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	if cfg.VPNBlockedPorts == nil {
		cfg.VPNBlockedPorts = DefaultVPNBlockedPorts
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 60 * time.Second
	}
	if cfg.TargetIdleTimeout == 0 {
		cfg.TargetIdleTimeout = 3600 * time.Second // 3x the 1200s heartbeat default
	}
	if cfg.ReconnectTTL == 0 {
		cfg.ReconnectTTL = 24 * time.Hour
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	asn := &ASNLoader{}
	configured := cfg.Limits
	asnLoad, err := prepareASN(&cfg.Limits, asn, nil)
	if err != nil {
		return nil, err
	}
	lim, err := newLimiter(cfg.Limits, cfg.Logger)
	if err != nil {
		return nil, err
	}
	if cfg.LockoutJournal != nil {
		lim.setJournal(cfg.LockoutJournal)
	}
	st := newBrokerStats(cfg.StatsWindow, cfg.StatsQuantum, nil)
	lim.setStats(st)
	loadTrust(lim, cfg.TrustFile, cfg.Logger)
	s := &Server{
		asn:              asn,
		configured:       configured,
		asnReload:        newASNReloader(),
		limits:           lim,
		pipes:            newPipeAdmitter(lim, cfg.CarrierMaxUnauthorizedPerSource, !cfg.CarrierPipeProbationOff),
		stats:            st,
		activity:         lim.activity,
		results:          &resultLog{log: cfg.Logger},
		cfg:              cfg,
		log:              cfg.Logger,
		targets:          map[uint64]*target{},
		reconnects:       map[uint64]*ReconnectRecord{},
		requests:         map[uint64]*request{},
		proxies:          map[string]*proxySession{},
		carrierExhausted: make(chan struct{}),
		console:          newOperatorConsole(),
		gate:             &carrier.HumanGate{},
		jobExit:          jobExitPolicy{allow: cfg.VPNTargetAllowlist, deny: cfg.VPNTargetDenylist, blocked: cfg.VPNBlockedPorts, public: cfg.PublicAddress},
	}
	s.pipes.setCaps(s.carrierUnauthorizedLimit(), s.carrierHTTPSLimit())
	if s.pipes.holdPending {
		s.pipes.churnWindow = s.pipeProbation() + churnSlack
	}
	s.reportASN(asnLoad)
	s.loadOrgs(cfg.Limits.ASNDownload)
	s.configureASNDownload(cfg.Limits.ASNDownload)
	s.logKnownASNs(true)
	s.SetAuditEvents(cfg.AuditEvents)
	for _, a := range cfg.nextHops() {
		if err := checkBrokerAddr(a); err != nil {
			return nil, fmt.Errorf("next hop: %w", err)
		}
	}
	if cfg.Upstream != nil {
		for _, a := range cfg.Upstream.brokers() {
			if err := checkBrokerAddr(a); err != nil {
				return nil, fmt.Errorf("upstream: %w", err)
			}
		}
	}
	// Detect the non-TCP carriers on the inside-CCB knobs: one shared pipe per
	// outside CCB, backing both upstream registration and outbound forwarding.
	ccs, err := s.detectCarriers()
	if err != nil {
		return nil, err
	}
	built := false
	defer func() {
		if !built {
			for _, cc := range ccs {
				cc.close()
			}
		}
	}()
	for _, cc := range ccs {
		cc.prompter = s.console.promptFor(cc.describe())
		// The inside role notices an exhausted pipe on its next dial; the
		// outside role notices it on accept. Either way the daemon watches one
		// channel.
		go func() {
			select {
			case <-cc.Exhausted():
				s.markCarrierExhausted()
			case <-cc.closed:
			}
		}()
	}
	s.hopCarriers = ccs
	if len(ccs) > 0 {
		s.carrier = ccs[0]
	}

	// Choose how an outbound proxy reaches a target: forward to a next-hop CCB
	// (inside CCB, two-CCB tunnel) or dial directly (exit CCB).
	out, err := s.outboundTransport()
	if err != nil {
		return nil, err
	}
	s.outbound = out
	if err := s.setUpJobProxy(); err != nil {
		return nil, err
	}
	if err := s.upstreamHops(); err != nil {
		return nil, err
	}
	if err := s.loadReconnects(); err != nil {
		return nil, err
	}
	s.srv = cedarserver.New(cfg.Security)
	s.srv.Authorizer = cfg.Authorizer
	s.srv.AdmitConnection = s.AdmitConnection
	// A client given the broker's address with ?sock= (as for a CCB behind
	// condor_shared_port) sends SHARED_PORT_CONNECT first. Every id reaches
	// this broker, so a pool's CCB addresses keep working when it replaces a
	// collector-hosted CCB.
	s.srv.AcceptSharedPortID = func(string) bool { return true }
	pending := pendingSaturated(s.srv)
	lim.rep.setSaturated(func(ep endpoint) bool { return pending() || lim.pendingBytesExcused(ep) })
	// A pending connection's CEDAR frame buffers count against its source's
	// pending bytes (pending_bytes.go).
	s.srv.ReceiveBudget = func(c net.Conn) stream.ReceiveBudget { return s.limits.receiveBudget(c) }
	if cfg.Tracing != nil && cfg.Tracing.Command != nil {
		s.srv.TraceCommand = cfg.Tracing.Command
	}
	s.RegisterOn(s.srv)
	built = true
	return s, nil
}

// loadTrust reads the known address blocks from file into lim, logging how
// it went.
func loadTrust(lim *limiter, file string, log *slog.Logger) {
	if n, err := lim.blocks.load(file); err != nil {
		log.Warn("could not read the known address blocks; starting with none", "file", file, "error", err)
	} else if file != "" {
		log.Info("known address blocks loaded", "file", file, "blocks", n)
	}
}

// RegisterOn registers the CCB command handlers onto an existing cedar
// command-dispatch server. A standalone htc-ccb registers on its own internal
// server (via New); a host daemon that wants an *embedded* CCB -- e.g. the
// collector serving CCB on its own shared command socket, like the C++ collector's
// ENABLE_CCB_SERVER -- creates the Server, calls RegisterOn(hostServer), then runs
// the host's own Serve loop and StartBackground for reconnect sweeping.
//
// The command server uses each command's registered levels to compute the
// session's ValidCommands after authentication (HTCondor's SECMAN ValidCommands, a
// C++ peer needs them to reuse the session) and, when the host server has an
// Authorizer, to authorize per command. CCB_REGISTER accepts DAEMON or any
// ADVERTISE_* level (matching the C++ ccb_server), and so does
// CCB_PROXY_CONNECT; CCB_REQUEST needs READ.
// CCB_REVERSE_CONNECT is raw (no security handshake), so it is registered with
// HandleRaw regardless of the host server's policy. For source lockouts on
// the host's socket, install AdmitConnection and AuditHook there too.
func (s *Server) RegisterOn(cs *cedarserver.Server) {
	cs.Handle(ccb.CommandRegister, s.handleRegister,
		"DAEMON", "ADVERTISE_STARTD", "ADVERTISE_SCHEDD", "ADVERTISE_MASTER")
	cs.Handle(ccb.CommandRequest, s.handleRequest, "READ")
	cs.HandleRaw(ccb.CommandReverseConnect, s.handleReverseConnect)
	// Outbound tunneling (opt-in): dial a target on a requester's behalf and
	// splice. The same levels as CCB_REGISTER -- the daemons that register
	// are the ones that tunnel out -- and never READ or the open level the raw
	// reverse-connect rendezvous uses, because it is an open-relay/SSRF risk.
	if s.cfg.OutboundProxy {
		cs.Handle(ccb.CommandProxyConnect, s.handleProxyConnect,
			"DAEMON", "ADVERTISE_STARTD", "ADVERTISE_SCHEDD", "ADVERTISE_MASTER")
	}
	// Inbound tunneling: an inside CCB answers a master's CCB_GET_TUNNEL_ADDRESS
	// with its derived tunnel address (Model 2 off-host CCB orchestration).
	if s.cfg.Upstream != nil {
		cs.Handle(ccb.CommandGetTunnelAddress, s.handleGetTunnelAddress, "DAEMON")
	}
	// The operator console. ADMINISTRATOR only: whoever holds it can answer a
	// password prompt from a host this broker logs into, which is as privileged
	// as the carrier's own credentials. Registered only when a carrier could
	// ever ask, so an ordinary broker does not carry the surface.
	if s.canAskAnOperator() {
		cs.Handle(CommandFinishLogin, s.handleFinishLogin, "ADMINISTRATOR")
	}
	// A job wrapper's registration. No authorization level: the handler
	// takes only FS, and only the accounts JobProxy.MayRegister names.
	if s.jobProxy != nil {
		cs.Handle(CommandJobProxyRegister, s.handleJobProxyRegister)
		s.InstallJobProxySecurity(cs)
	}
}

// CommandServer returns the cedar command server New registered the CCB
// handlers on, for a caller that adds commands to it (e.g. the DaemonCore
// defaults) or serves it with its own accept loop instead of Serve. Such a
// caller calls StartBackground itself.
func (s *Server) CommandServer() *cedarserver.Server {
	return s.srv
}

// StartBackground starts the server's background maintenance (reconnect-record
// sweeping, the carrier listener, upstream registration) under ctx. A standalone
// server does this from Serve; an embedded server whose host runs the Serve loop
// must call it explicitly. Only the first call has an effect, so Serve may run on
// several listeners.
func (s *Server) StartBackground(ctx context.Context) {
	s.bgOnce.Do(func() {
		s.bgStarted.Store(true)
		s.startBackground(ctx)
	})
}

// WaitBackground waits, up to d, for the background work started by
// StartBackground to finish its last chores once its context has ended --
// saving the known address blocks (TrustFile) -- and reports whether it did.
// It returns true at once if the background work was never started.
func (s *Server) WaitBackground(d time.Duration) bool {
	if !s.bgStarted.Load() {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.limits.runDone:
		return true
	case <-t.C:
		return false
	}
}

func (s *Server) startBackground(ctx context.Context) {
	// Lockout scoring reads the command server's audit events. It goes in
	// front of whatever hook is there already (a daemon's audit journal), so
	// what the journal keeps or drops does not change what is scored, and it
	// is installed before anything is served.
	next := s.srv.Audit
	if next == nil && s.srv.SecurityConfig != nil {
		next = s.srv.SecurityConfig.Audit
	}
	s.srv.Audit = s.AuditHook(next)
	go s.limits.run(ctx, time.Minute)
	go s.activity.run(ctx)
	s.startASNDownload(ctx)
	if s.cfg.ReconnectStore != nil {
		go s.sweepLoop(ctx)
	}
	if s.cfg.CarrierListen != "" {
		s.startCarrierListener(ctx)
	}
	if len(s.hopCarriers) > 0 || len(s.jobCarriers) > 0 {
		go func() {
			<-ctx.Done()
			for _, cc := range append(s.hopCarriers, s.jobCarriers...) {
				cc.close()
			}
		}()
	}
	if jp := s.jobProxy; jp != nil {
		for _, cc := range s.jobCarriers {
			go cc.closeWhenIdle(ctx, jp.cfg.TunnelIdleTimeout)
		}
		jp.start(ctx)
	}
	if s.cfg.Upstream != nil {
		s.startUpstream(ctx)
	}
}

// loadReconnects restores persisted reconnect records and advances nextID past
// the highest known CCBID (plus a guard for records that may not have been
// flushed before a prior crash), mirroring the C++ LoadReconnectInfo behavior.
func (s *Server) loadReconnects() error {
	if s.cfg.ReconnectStore == nil {
		return nil
	}
	recs, err := s.cfg.ReconnectStore.Load(context.Background())
	if err != nil {
		return fmt.Errorf("loading reconnect records: %w", err)
	}
	var maxID uint64
	for i := range recs {
		r := recs[i]
		s.reconnects[r.CCBID] = &r
		if r.CCBID > maxID {
			maxID = r.CCBID
		}
	}
	s.noteEndpointsLocked()
	if maxID > 0 {
		// Guard against handing out a CCBID that a pre-restart registration may
		// have been assigned but not yet persisted.
		s.nextID = maxID + 100
	}
	s.log.Info("ccb reconnect records loaded", "count", len(recs), "next_ccbid", s.nextID+1)
	return nil
}

// Serve accepts connections on l until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	s.log.Info("CCB server started", "address", s.cfg.PublicAddress, "listen", l.Addr().String())
	s.StartBackground(ctx)
	return s.srv.Serve(ctx, l)
}

// sweepLoop periodically removes stale reconnect records until ctx is cancelled.
func (s *Server) sweepLoop(ctx context.Context) {
	interval := s.cfg.ReconnectTTL / 24
	if interval < time.Minute {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.SweepReconnects()
		}
	}
}

// contactString builds the contact string advertised to a local registrant
// whose route from this broker is ids (the registrant's own id, or a carrier's
// id and then the registrant's). For an inside CCB (Upstream configured) that
// has completed upstream registration, the broker prefix is each of this CCB's
// tunnel contacts ("<outside>#<id>"), so the registrant's contact lists one
// nested contact per upstream ("<outsideA>#<a>#<its id> <outsideB>#<b>#<its
// id>"); otherwise it is this CCB's own public address.
func (s *Server) contactString(ids ...uint64) string {
	var route strings.Builder
	for _, id := range ids {
		route.WriteByte('#')
		route.WriteString(strconv.FormatUint(id, 10))
	}
	tcs := s.TunnelContacts()
	if len(tcs) == 0 {
		return s.cfg.PublicAddress + route.String()
	}
	parts := make([]string, len(tcs))
	for i, tc := range tcs {
		parts[i] = tc + route.String()
	}
	return strings.Join(parts, " ")
}

// authorize applies the configured ALLOW_/DENY_ policy for command, verifying
// the identity the peer is authorized as (cedarserver.Conn.AuthorizationUser:
// unauthenticated@unmapped for a peer that did not authenticate) against the
// authorization levels the command was registered with (the single source of
// truth also used to advertise ValidCommands). It returns nil if authorized (or
// if no policy is configured), and a descriptive error otherwise.
func (s *Server) authorize(c *cedarserver.Conn, command int) error {
	if s.cfg.Authorizer == nil {
		return nil
	}
	user := c.AuthorizationUser()
	for _, perm := range s.srv.CommandPerms(command) {
		if s.cfg.Authorizer(perm, c.RemoteAddr, user) {
			return nil
		}
	}
	return fmt.Errorf("authorization denied for command %d from %s (user %q)", command, c.RemoteAddr, user)
}

// mayCarryJobs reports whether c's peer may send jobs' traffic here.
func (s *Server) mayCarryJobs(c *cedarserver.Conn) bool {
	return s.cfg.VPNAuthorizer != nil && s.cfg.VPNAuthorizer(c.RemoteAddr, c.AuthorizationUser())
}

// notePipeAuthorized records, for a command that arrived over a carrier pipe,
// that the pipe's peer has been authorized: the command was authorized at
// DAEMON or an ADVERTISE_* level (CCB_REGISTER, CCB_PROXY_CONNECT) by a peer
// that authenticated. The pipe's transport then lifts the limits it started
// with, and the pipe's probation ends. A session that did not authenticate
// does not count, however the policy treats it.
func (s *Server) notePipeAuthorized(c *cedarserver.Conn) {
	if c.Negotiation == nil || !c.Negotiation.Authentication || c.Negotiation.User == "" {
		return
	}
	conn := c.Stream.GetConnection()
	if t := pipeTicketOf(conn); t != nil {
		t.commandAuthorizes(s.vouchesAs(c))
	}
	if _, onPipe := carrier.PipeIDOf(conn); onPipe && carrier.AuthorizePipe(conn) {
		s.log.Debug("carrier pipe authorized", "remote", c.RemoteAddr, "user", c.Negotiation.User)
	}
}

// vouchesAs reports whether a registration or pipe authorization on c
// vouches for its source: its peer authenticated as a real identity.
func (s *Server) vouchesAs(c *cedarserver.Conn) bool {
	return s.cfg.anyIdentityVouches || negotiatedRealIdentity(c)
}

// negotiatedRealIdentity reports whether c's peer authenticated as a real
// identity, as vouches judges an audit event.
func negotiatedRealIdentity(c *cedarserver.Conn) bool {
	n := c.Negotiation
	return n != nil && n.Authentication && realIdentity(n.User, string(n.NegotiatedAuth))
}

// peerIP extracts the IP from a "host:port" peer address, returning nil if it
// cannot be parsed.
func peerIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return net.ParseIP(host)
}

// handleRegister handles CCB_REGISTER: assign a ccbid, reply, then service the
// persistent connection (result reports + heartbeats) until it drops.
func (s *Server) handleRegister(ctx context.Context, c *cedarserver.Conn) error {
	rt := s.traceRegister(ctx, c)
	defer rt.end(TraceError) // every path below that does not report its own outcome
	if err := s.authorize(c, ccb.CommandRegister); err != nil {
		rt.end(TraceDenied)
		s.log.Warn("register denied", "remote", c.RemoteAddr, "error", err)
		return err
	}
	s.notePipeAuthorized(c)
	// Rate and cap before anything else: a refused registration is closed
	// unanswered, and the daemon's CCB client retries it later.
	conn := c.Stream.GetConnection()
	ep := s.limits.endpointOf(conn)
	if err := s.limits.take(ctx, kindRegister, s.maxWait(), ep); err != nil {
		rt.limited(err)
		return fmt.Errorf("register: %w", err)
	}
	releaseReg, err := s.limits.acquire(kindRegistrations, ep)
	if err != nil {
		rt.limited(err)
		return fmt.Errorf("register: %w", err)
	}
	defer releaseReg()

	ad, err := ccb.ReadControlAd(ctx, c.Stream)
	if err != nil {
		rt.malformed(auditUnreadable)
		return fmt.Errorf("register: reading ad: %w", err)
	}
	name := ccb.AdString(ad, ccb.AttrName)
	reqCookie := ccb.AdString(ad, ccb.AttrClaimID)
	prevContact := ccb.AdString(ad, ccb.AttrCCBID)
	rt.registrant(name, prevContact)

	// An inside CCB must not hand out a contact before it knows its own tunnel
	// address: contactString would fall back to this broker's PublicAddress,
	// which on a restricted node is private, and the registrant would advertise
	// that to the pool as its permanent, unroutable contact. Upstream
	// registration takes real time over a carrier (seconds through an HTTP
	// proxy), so an EP starting alongside this broker loses that race routinely.
	// Wait, bounded; refuse rather than answer with a flat contact, since the
	// registrant's CCBListener retries but never re-registers a contact it
	// already accepted.
	if s.cfg.Upstream != nil {
		wctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
		waitStart := time.Now()
		err := s.WaitTunnelReady(wctx)
		cancel()
		rt.result().TunnelWait = time.Since(waitStart)
		if err != nil {
			rt.end(TraceNotReady)
			s.log.Warn("register refused: this inside CCB is not tunnel-ready, so the contact would not nest",
				"name", name, "remote", c.RemoteAddr, "waited", s.cfg.RequestTimeout, "error", err)
			return fmt.Errorf("register: inside CCB not tunnel-ready after %s: %w", s.cfg.RequestTimeout, err)
		}
	}

	t := &target{
		name:         name,
		stream:       c.Stream,
		conn:         conn,
		ep:           ep,
		registeredAt: time.Now(),
	}
	t.lastHeard.Store(t.registeredAt.UnixNano())
	t.lim.Store(s.limits.targetLimitsFor(ep))
	if cid, ok := s.carrierOf(t.conn); ok {
		t.carrierID = cid
	}

	peerIPStr := ""
	if ip := peerIP(c.RemoteAddr); ip != nil {
		peerIPStr = ip.String()
	}

	s.mu.Lock()
	// Reconnect: honor a prior ccbid if the presented cookie (and, unless
	// reconnect-from-any-ip is allowed, the peer IP) matches a known record.
	// The record survives target disconnect and broker restart, so the target
	// keeps its advertised sinful. refused says why a prior ccbid was not
	// honored, for the audit record.
	reused := false
	refused := ""
	if prevContact != "" {
		prevID, ok := parseContactID(prevContact)
		rec := s.reconnects[prevID]
		switch {
		case !ok:
			refused = reconnectBadContact
		case reqCookie == "":
			refused = reconnectNoCookie
		case rec == nil:
			refused = reconnectUnknownCCBID
		case rec.Cookie != reqCookie:
			refused = reconnectBadCookie
		case !s.cfg.ReconnectAllowAnyIP && rec.PeerIP != peerIPStr:
			refused = reconnectOtherIP
		default:
			t.id = prevID
			t.cookie = rec.Cookie // keep the client's existing ClaimId valid
			reused = true
		}
	}
	// A target reconnecting while its previous connection is still open
	// replaces it, as in HTCondor's CCB: the previous connection is closed
	// below, and its handler leaves the new registration in place.
	var replaced *target
	if reused {
		replaced = s.targets[t.id]
	}
	if !reused {
		cookie, err := ccb.GenerateConnectID()
		if err != nil {
			s.mu.Unlock()
			return err
		}
		s.nextID++
		t.id = s.nextID
		t.cookie = cookie
	}
	// Requests can find the target from here on. Holding its write lock keeps
	// them behind the registration reply, which the daemon must see first.
	t.writeMu.Lock()
	s.targets[t.id] = t
	rec := &ReconnectRecord{
		CCBID:     t.id,
		Cookie:    t.cookie,
		PeerIP:    peerIPStr,
		Name:      name,
		UpdatedAt: time.Now(),
	}
	s.reconnects[t.id] = rec
	s.noteEndpointsLocked()
	s.mu.Unlock()

	if replaced != nil {
		s.log.Info("closing a target's previous connection: it reconnected", "ccbid", t.id, "name", replaced.name)
		_ = replaced.conn.Close()
	}

	if s.cfg.ReconnectStore != nil {
		s.cfg.ReconnectStore.Put(*rec)
	}

	contact := s.contactString(t.id)
	if t.carrierID != 0 {
		// Nest through the carrier's id so a client reading this contact takes
		// the streaming path. Nothing lives behind that id but this broker.
		contact = s.carrierContactString(t.carrierID, t.id)
	}
	reply := ccb.NewAd(map[string]any{
		ccb.AttrCommand:      ccb.CommandRegister,
		ccb.AttrCCBID:        contact,
		ccb.AttrClaimID:      t.cookie,
		ccb.AttrCCBStreaming: true,
	})
	rr := rt.result()
	rr.CCBID, rr.Reconnect, rr.Carrier = t.id, reused, t.carrierID != 0
	rt.assigned(contact, refused)
	err = ccb.WriteControlAd(ctx, t.stream, reply)
	t.writeMu.Unlock()
	if err != nil {
		s.removeTarget(t)
		return fmt.Errorf("register: reply: %w", err)
	}
	if s.afterRegisterReply != nil {
		s.afterRegisterReply()
	}
	rt.end(TraceOK)
	if reused {
		s.stats.inc(statReconnects)
	}
	// A source holding a registration made as a real identity (not
	// anonymous, unmapped or CLAIMTOBE) is never locked out: it is vouched
	// for while the registration lives and for a while after.
	if s.vouchesAs(c) {
		s.limits.noteTrusted(ep, trustCauseRegistration)
		defer s.limits.rep.registered(ep)()
	}
	// The command is answered; the registration it opened lives for days, and
	// a span is exported only when it ends.
	c.FinishTrace()
	s.log.Info("target registered", "ccbid", contact, "name", name, "remote", c.RemoteAddr)

	// Service the persistent socket until it drops.
	dropped := s.activity.registered(ep)
	reason := dropReason(ctx, s.serveTarget(ctx, t))
	ended := "target deregistered"
	if s.removeTarget(t) {
		dropped(reason)
	} else {
		ended = "target's previous connection closed"
		dropped(dropReplaced)
	}
	s.log.Info(ended, "ccbid", contact, "name", name, "remote", c.RemoteAddr,
		"connected_for", time.Since(t.registeredAt).Round(time.Second), "reason", reason)
	return nil
}

// serveTarget reads result reports and heartbeats from a target's persistent
// connection until it errors, and returns that error. If TargetIdleTimeout is set, a target that sends
// nothing (not even a heartbeat) for that long is reaped -- the goroutine-per-
// target equivalent of the C++ CCB's polling reap of a silently-dead target
// (e.g. a network partition with no TCP RST), so its registration does not leak.
func (s *Server) serveTarget(ctx context.Context, t *target) error {
	for {
		// Pace a daemon that talks too much by reading from it more slowly:
		// TCP pushes back on it, and nothing it sent is lost.
		if ml := t.lim.Load().message; ml != nil {
			if err := ml.Wait(ctx); err != nil {
				return err
			}
		}
		if s.cfg.TargetIdleTimeout > 0 {
			_ = t.conn.SetReadDeadline(time.Now().Add(s.cfg.TargetIdleTimeout))
		}
		ad, err := ccb.ReadControlAd(ctx, t.stream)
		if err != nil {
			return err
		}
		t.lastHeard.Store(time.Now().UnixNano())
		if cmd, ok := ccb.AdInt(ad, ccb.AttrCommand); ok && int(cmd) == ccb.CommandAlive {
			// Echo heartbeat.
			_ = t.write(ctx, ccb.NewAd(map[string]any{ccb.AttrCommand: ccb.CommandAlive}))
			continue
		}
		// Otherwise a result report for a standard-mode request.
		s.deliverResult(ad)
	}
}

// dropReplaced is the drop reason counted for a connection its daemon
// replaced by registering again while it was still open.
const dropReplaced = "replaced by a new connection"

// dropReason says in a log line why a target's connection ended, given the
// error serveTarget returned.
func dropReason(ctx context.Context, err error) string {
	switch {
	case ctx.Err() != nil:
		return "broker stopping"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "idle past TargetIdleTimeout"
	case errors.Is(err, syscall.ETIMEDOUT):
		// TCP keepalive or retransmission: the path is gone, not the daemon's
		// heartbeat.
		return "connection timed out"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, io.EOF):
		return "closed by the other end"
	case errors.Is(err, net.ErrClosed):
		return "closed by the broker"
	}
	return err.Error()
}

// deliverResult routes a target's result report to the waiting requester.
func (s *Server) deliverResult(ad *classad.ClassAd) {
	reqIDStr := ccb.AdString(ad, ccb.AttrRequestID)
	reqID, err := strconv.ParseUint(reqIDStr, 10, 64)
	if err != nil {
		return
	}
	s.mu.Lock()
	req, ok := s.requests[reqID]
	s.mu.Unlock()
	if !ok {
		return
	}
	success, _ := ccb.AdBool(ad, ccb.AttrResult)
	res := replyResult{success: success, errMsg: ccb.AdString(ad, ccb.AttrErrorString)}
	select {
	case req.replyCh <- res:
	default:
	}
}

// removeTarget removes t's registration, unless a reconnect has replaced t
// with a newer connection, and reports whether it did.
func (s *Server) removeTarget(t *target) bool {
	id := t.id
	s.mu.Lock()
	if s.targets[id] != t {
		s.mu.Unlock()
		return false
	}
	delete(s.targets, id)
	s.noteEndpointsLocked()
	// Keep the reconnect record (so the target can reclaim its CCBID), but
	// stamp it so the sweep TTL counts from disconnect.
	var rec *ReconnectRecord
	if r, ok := s.reconnects[id]; ok {
		r.UpdatedAt = time.Now()
		cp := *r
		rec = &cp
	}
	s.mu.Unlock()

	if rec != nil && s.cfg.ReconnectStore != nil {
		s.cfg.ReconnectStore.Put(*rec)
	}
	return true
}

// SweepReconnects removes reconnect records for targets that are not currently
// connected and whose records are older than ReconnectTTL, mirroring the C++
// SweepReconnectInfo. It is safe to call periodically.
func (s *Server) SweepReconnects() {
	cutoff := time.Now().Add(-s.cfg.ReconnectTTL)
	var stale []uint64
	s.mu.Lock()
	for id, rec := range s.reconnects {
		if _, live := s.targets[id]; live {
			continue
		}
		if rec.UpdatedAt.Before(cutoff) {
			stale = append(stale, id)
		}
	}
	for _, id := range stale {
		delete(s.reconnects, id)
	}
	s.noteEndpointsLocked()
	s.mu.Unlock()

	if s.cfg.ReconnectStore != nil {
		for _, id := range stale {
			s.cfg.ReconnectStore.Delete(id)
		}
	}
	if len(stale) > 0 {
		s.log.Info("ccb reconnect records swept", "count", len(stale))
	}
}

// noteEndpointsLocked updates the endpoint gauges from the tables: targets
// connected now, and registrations that can still be reclaimed. Called with
// s.mu held after each change to either.
func (s *Server) noteEndpointsLocked() {
	s.stats.gaugeSet(gaugeEndpointsConnected, int64(len(s.targets)))
	s.stats.gaugeSet(gaugeEndpointsRegistered, int64(len(s.reconnects)))
}

// parseTargetID parses the CCBID a requester names in a CCB_REQUEST. Per the
// protocol this is the BARE numeric ccbid (both CCBClient and the Go client send
// only the id for the hop). Parsing is STRICT -- a value not wholly consumed as a
// single unsigned integer is rejected -- which is what makes an *old* client's
// mis-parse of a nested contact fail cleanly: an old client splits on the first
// '#' and sends e.g. "42#17", which we reject rather than lenient-routing to
// registrant 42 (see the CCB tunneling design §4.7). Do NOT accept a full
// "addr#id" contact here; that fallback would reintroduce the leniency.
func parseTargetID(s string) (uint64, bool) {
	id, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, false
	}
	return id, true
}

// parseContactID extracts the numeric ccbid from a contact string "addr#id".
func parseContactID(contact string) (uint64, bool) {
	_, idStr, ok := addresses.SplitCCBContact(contact)
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil {
		return 0, false
	}
	return id, true
}

// AdmitConnection decides whether to take a new connection, before anything
// is read from it: it applies the per-source connection rate and the cap on a
// source's connections still in their security handshake. New installs it on
// the server's own command server; a host daemon serving the CCB commands on
// its server (RegisterOn) installs it there if it wants the CCB's limits on
// its socket.
func (s *Server) AdmitConnection(conn net.Conn) (func(), error) {
	return s.limits.admitConn(conn)
}

// AuditHook returns a cedar audit hook that scores each event for source
// lockouts and then passes it to next (which may be nil). StartBackground
// installs it on the server's own command server; a host serving the CCB
// commands on its own server (RegisterOn) installs it there, along with
// AdmitConnection, to have lockouts on its socket. Whether the broker is
// saturated, which excuses handshakes cut off part-way, is judged by the
// pending connections of the server's own command server, not the host's.
func (s *Server) AuditHook(next cedaraudit.Hook) cedaraudit.Hook {
	return func(ctx context.Context, e cedaraudit.Event) {
		s.limits.rep.observe(ctx, s.limits, e)
		if next != nil {
			next(ctx, e)
		}
	}
}

// SetLimits replaces the rate-limit policy while the server runs, as a
// reconfig does. Rate buckets restart full; what sources hold (registrations,
// relayed connections) stays counted, so a lowered cap applies to new work at
// once without disturbing what exists.
//
// With Limits.ASNFiles set and Limits.ASNTable nil, the files are reloaded if
// they changed since they were last loaded. If they cannot be loaded, the
// table in force stays in use; if there is none, SetLimits fails when a class
// lists ASNs and otherwise goes on without a table. A failure SetLimits goes
// on from is logged and counted once the policy is installed. With
// Limits.ASNDownload.Prefixes on, the downloaded files are loaded with
// ASNFiles (the previous download of each standing in for a current one that
// does not load), and a failure never refuses the policy. A changed
// Limits.ASNDownload restarts the downloads.
func (s *Server) SetLimits(l Limits) error {
	s.setLimits.Lock()
	defer s.setLimits.Unlock()
	configured := l
	load, err := prepareASN(&l, s.asn, s.limits.policy().limits.ASNTable)
	if err != nil {
		return err
	}
	p, err := compilePolicy(l)
	if err != nil {
		return err
	}
	s.limits.setPolicy(p)
	s.configured = configured
	if load.reset {
		s.asn.Reset()
	}
	s.reportASN(load)
	s.loadOrgs(l.ASNDownload)
	s.configureASNDownload(l.ASNDownload)
	s.refreshTargetLimits()
	s.logKnownASNs(false)
	return nil
}

// refreshTargetLimits gives each registered target the limits of the
// policy in force.
func (s *Server) refreshTargetLimits() {
	s.mu.Lock()
	targets := make([]*target, 0, len(s.targets))
	for _, t := range s.targets {
		targets = append(targets, t)
	}
	s.mu.Unlock()
	for _, t := range targets {
		t.lim.Store(s.limits.targetLimitsFor(t.ep))
	}
}

// configureASNDownload makes the downloads follow d, restarting them if it
// changed. The caller holds setLimits.
func (s *Server) configureASNDownload(d ASNDownload) {
	if d == s.asnDLCfg {
		return
	}
	if s.asnDLStop != nil {
		s.asnDLStop()
		s.asnDLStop = nil
	}
	s.asnDLCfg = d
	if !d.Active() {
		s.asnDL.Store(nil)
		return
	}
	opts := asn.Options{Product: asnProduct, ProductURL: asnProductURL, ProductModule: asnProductModule,
		Logger: s.log, OnInstall: s.asnReload.notify}
	if h := s.cfg.asnHooks; h != nil {
		opts.Client, opts.RandN = h.client, h.randN
	}
	dl := asn.NewDownloader(d, opts)
	s.asnDL.Store(dl)
	if s.asnBG != nil {
		s.asnDLStop = dl.Start(s.asnBG)
	}
}

// startASNDownload starts the downloads, and the reloads that follow them,
// under ctx.
func (s *Server) startASNDownload(ctx context.Context) {
	s.setLimits.Lock()
	defer s.setLimits.Unlock()
	s.asnBG = ctx
	go s.asnReload.run(ctx, s.reloadASN)
	if dl := s.asnDL.Load(); dl != nil {
		s.asnDLStop = dl.Start(ctx)
	}
}

// reloadASN rereads the downloaded files after a download installed one,
// and puts a changed prefix-to-AS table in force without the rest of a
// reconfig: rate buckets and per-source state stay.
func (s *Server) reloadASN() {
	s.setLimits.Lock()
	defer s.setLimits.Unlock()
	l := s.configured
	s.loadOrgs(l.ASNDownload)
	if l.ASNTable != nil {
		return
	}
	inForce := s.limits.policy().limits.ASNTable
	load, err := prepareASN(&l, s.asn, inForce)
	if err != nil {
		s.log.Error("prefix-to-AS data not reloaded", "error", err)
		return
	}
	if l.ASNTable != inForce {
		p, err := compilePolicy(l)
		if err != nil {
			s.log.Error("prefix-to-AS data not applied", "error", err)
			return
		}
		s.limits.setTable(p)
		s.refreshTargetLimits()
		s.logKnownASNs(false)
	}
	s.reportASN(load)
}

// loadOrgs loads the AS organizations file the downloads keep (or the
// previous download, if the current one does not load), or drops the table
// when d does not download it. The caller holds setLimits, or is New.
func (s *Server) loadOrgs(d ASNDownload) {
	rep := s.limits.rep
	if !d.Orgs {
		rep.orgs.Store(nil)
		s.asnOrgs.Reset()
		return
	}
	primary, fallback := asn.OrgFiles(d.Dir)
	paths := primary
	if fallback != nil {
		paths = append(paths, fallback...)
	}
	if len(paths) == 0 {
		return
	}
	t, fresh, errs := s.asnOrgs.Load(paths)
	if len(errs) > 0 {
		s.asnOrgFailures.Add(1)
		if dl := s.asnDL.Load(); dl != nil {
			dl.Recheck(asn.JobOrgs)
		}
		if t != nil {
			s.log.Warn("AS organization file did not load; using the previous one", "error", errors.Join(errs...),
				"file", t.Info().File.Path)
		} else {
			s.log.Error("AS organization data not loaded; log lines name ASNs without their holders",
				"error", errors.Join(errs...))
		}
	}
	if fresh {
		i := t.Info()
		s.log.Info("AS organization data loaded", "file", i.File.Path, "asns", i.ASNs, "orgs", i.Orgs,
			"skipped_records", i.Skipped, "data_time", i.File.ModTime.UTC().Format(time.RFC3339))
	}
	rep.orgs.Store(t)
}

// asnLoad is what loading the prefix-to-AS files came to, reported once
// the policy that uses it is installed.
type asnLoad struct {
	files []string
	table *ASNTable // the table now in the policy
	fresh bool      // table was just loaded and was not in force before
	err   error     // the files could not be loaded; table is the one kept
	reset bool      // no files: empty the loader once the policy is installed
	// partialErr is why the first choice of files did not load, when
	// others were loaded in their place: the previous downloads, or one
	// source without the other.
	partialErr error
	// downloadDamaged: a current downloaded file did not load, and the
	// table came from other files.
	downloadDamaged bool
	// waiting: downloading, with no file yet and no table in force.
	waiting bool
	// asnClasses: a class lists ASNs.
	asnClasses bool
	dir        string
}

// prepareASN fills in l.ASNTable through loader, unless l already has a
// table, from l.ASNFiles and, when l.ASNDownload.Prefixes is on, from the
// downloaded files. It tries, in order: both sources with the current
// downloads; both with the previous downloads in place of the current ones;
// the downloads alone, current then previous; and the administrator's
// files alone -- so that one source that does not load does not keep the
// other out. inForce is the table of the policy in force. With no files it
// asks for loader to be reset once the policy is installed, so that a later
// failure cannot bring back a table no longer in force. A failed load keeps
// inForce; with none, it is an error only if a class lists ASNs and nothing
// is downloaded.
func prepareASN(l *Limits, loader *ASNLoader, inForce *ASNTable) (asnLoad, error) {
	if l.ASNTable != nil {
		return asnLoad{}, nil
	}
	downloading := l.ASNDownload.Prefixes
	admin := slices.Clone(l.ASNFiles)
	var cur, prev []string
	if downloading {
		cur, prev = asn.PrefixFiles(l.ASNDownload.Dir)
	}
	candidates := [][]string{append(slices.Clone(admin), cur...)}
	if prev != nil {
		candidates = append(candidates, append(slices.Clone(admin), prev...))
	}
	if len(admin) > 0 && len(cur) > 0 {
		candidates = append(candidates, cur)
		if prev != nil {
			candidates = append(candidates, prev)
		}
		candidates = append(candidates, admin)
	}
	load := asnLoad{files: candidates[0], asnClasses: classesListASNs(l.Classes), dir: l.ASNDownload.Dir}
	if len(candidates[0]) == 0 {
		if !downloading {
			return asnLoad{reset: true}, nil
		}
		load.table, load.waiting = inForce, inForce == nil
		l.ASNTable = inForce
		return load, nil
	}
	t, err := loader.Load(candidates[0])
	for _, c := range candidates[1:] {
		if err == nil {
			break
		}
		if t2, err2 := loader.Load(c); err2 == nil {
			load.partialErr, load.files, t, err = err, c, t2, nil
			// The current downloads are not all in use.
			load.downloadDamaged = !containsAll(c, cur)
		}
	}
	if err != nil {
		if inForce == nil && load.asnClasses && !downloading {
			return load, fmt.Errorf("ccbserver: loading prefix-to-AS data: %w", err)
		}
		load.err = err
		t = inForce
	}
	load.table = t
	load.fresh = err == nil && t != inForce
	l.ASNTable = t
	return load, nil
}

func containsAll(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

func classesListASNs(classes []NetworkClass) bool {
	for _, c := range classes {
		if len(c.ASNs) > 0 {
			return true
		}
	}
	return false
}

// reportASN logs and counts what loading the prefix-to-AS files came to.
func (s *Server) reportASN(load asnLoad) {
	files := strings.Join(load.files, ",")
	if load.partialErr != nil {
		s.asnFailures.Add(1)
		s.log.Warn("prefix-to-AS files did not all load; using the ones that did", "error", load.partialErr,
			"files", files)
		if dl := s.asnDL.Load(); dl != nil && load.downloadDamaged {
			dl.Recheck(asn.JobPrefixes)
		}
	}
	switch {
	case load.waiting && load.asnClasses:
		s.log.Warn("prefix-to-AS data not downloaded yet; network classes that list ASNs match no source until it is",
			"dir", load.dir)
	case load.waiting:
		s.log.Info("prefix-to-AS data not downloaded yet; running without it until it is", "dir", load.dir)
	case load.err != nil && load.table == nil && load.asnClasses:
		s.asnFailures.Add(1)
		s.log.Error("prefix-to-AS data not loaded; network classes that list ASNs match no source until a download succeeds",
			"error", load.err, "files", files)
	case load.err != nil && load.table != nil:
		s.asnFailures.Add(1)
		i := load.table.Info()
		kept := make([]string, len(i.Files))
		for n, f := range i.Files {
			kept[n] = f.Path
		}
		s.log.Error("prefix-to-AS data not reloaded; keeping the table in force", "error", load.err,
			"files", files, "kept_files", strings.Join(kept, ","), "kept_loaded", i.LoadedAt.UTC().Format(time.RFC3339))
	case load.err != nil:
		s.asnFailures.Add(1)
		s.log.Error("prefix-to-AS data not loaded; running without it, as no network class lists ASNs",
			"error", load.err, "files", files)
	case load.fresh:
		i := load.table.Info()
		s.log.Info("prefix-to-AS data loaded", "files", files,
			"prefixes_v4", i.PrefixesV4, "prefixes_v6", i.PrefixesV6, "ranges", i.Ranges,
			"origin_sets", i.OriginSets, "skipped_lines", i.Skipped, "load_time", i.LoadTime.Round(time.Millisecond),
			"data_time", i.OldestData().UTC().Format(time.RFC3339))
		if i.Skipped > 0 {
			s.log.Warn("prefix-to-AS lines skipped: they did not parse", "count", i.Skipped,
				"examples", strings.Join(i.SkippedExamples, "; "))
		}
	}
}

// Limits returns the rate-limit policy in force.
func (s *Server) Limits() Limits {
	return s.limits.policy().limits
}

func (s *Server) maxWait() time.Duration {
	return s.limits.policy().limits.MaxWait
}

// beginTargetRequest admits one request forwarded to t against the limits on
// t itself, which protect the daemon rather than the broker: how often it is
// asked, and how many requests it may have unanswered. end marks the request
// answered; it is safe to call more than once.
func (s *Server) beginTargetRequest(ctx context.Context, t *target) (end func(), err error) {
	tl := t.lim.Load()
	if err := s.limits.takeTargetRequest(ctx, tl, t.id, s.maxWait()); err != nil {
		return func() {}, err
	}
	n := t.pending.Add(1)
	if tl != nil && tl.maxPending > 0 && n > int64(tl.maxPending) {
		t.pending.Add(-1)
		e := &LimitError{
			What:   "pending requests",
			Scope:  "per-target",
			Class:  tl.class,
			Source: fmt.Sprintf("ccbid %d", t.id),
			Limit:  fmt.Sprintf("%d at once", tl.maxPending),
		}
		s.limits.refusals.note(e)
		return func() {}, e
	}
	var once sync.Once
	return func() { once.Do(func() { t.pending.Add(-1) }) }, nil
}

// proxyAddrSinful returns the broker's rendezvous address as an HTCondor sinful.
func (s *Server) proxyAddrSinful() string {
	return "<" + strings.Trim(s.cfg.PublicAddress, "<>") + ">"
}

// outboundTransport builds how an outbound proxy reaches its target: through
// the next hops, or directly when there are none.
func (s *Server) outboundTransport() (outboundTransport, error) {
	cfg := s.cfg
	hops := cfg.nextHops()
	if len(hops) == 0 {
		return &tcpDirectTransport{s: s}, nil
	}
	if cfg.OutboundNextHopSecurity == nil {
		return nil, fmt.Errorf("ccbserver: OutboundNextHopSecurity is required when OutboundNextHop is set")
	}
	var nts []hopTransport
	var err error
	for _, hop := range hops {
		// Trivial self-loop guard. A deeper A->B->A cycle is a
		// misconfiguration bounded by the connect timeout; the wire format
		// carries no hop counter, so we cannot detect it here without
		// breaking §4.1 compatibility. (Skipped for a carrier next-hop,
		// which is not a "host:port" self.)
		if !isCarrier(hop) {
			if h := strings.Trim(hop, "<>"); h == cfg.PublicAddress || h == s.proxyAddrSinful() {
				return nil, fmt.Errorf("ccbserver: OutboundNextHop %q points at this broker (routing loop)", hop)
			}
		}
		nt := &nextHopTransport{
			broker:  hop,
			sec:     nextHopSecurity(cfg.OutboundNextHopSecurity, cfg.Tracing),
			timeout: cfg.RequestTimeout,
		}
		if cc := s.carrierFor(hop); cc != nil {
			nt.dial = cc.dial // forward the proxy-connect over the carrier pipe
			nt.vpnOwn = cfg.VPNOwnCarrier
			if nt.jobs, err = s.jobCarrier(cc.ref); err != nil {
				return nil, err
			}
		}
		nts = append(nts, hopTransport{broker: hop, t: nt})
	}
	if len(nts) == 1 {
		return nts[0].t, nil
	}
	return newMultiHopTransport(nts, s.hopUp, cfg.outboundHopStagger, 0, cfg.RequestTimeout), nil
}

// upstreamHops sets up one upstream registration per configured upstream.
func (s *Server) upstreamHops() error {
	up := s.cfg.Upstream
	if up == nil {
		return nil
	}
	brokers := up.brokers()
	if len(brokers) == 0 || up.Security == nil {
		return fmt.Errorf("ccbserver: Upstream requires BrokerAddr and Security")
	}
	seen := map[string]bool{}
	for _, b := range brokers {
		key := strings.Trim(strings.TrimSpace(b), "<>")
		if r, ok := parseCarrierRef(b); ok {
			key = r.describe()
		}
		if seen[key] {
			return fmt.Errorf("ccbserver: upstream %q is listed twice", b)
		}
		seen[key] = true
		s.hops = append(s.hops, &upstreamHop{addr: b})
	}
	s.tunnelReady = make(chan struct{})
	return nil
}
