package ccbserver

import (
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
)

// Rate is a token bucket: PerSecond sustained, up to Burst at once. A zero
// PerSecond means no limit. A zero Burst with a non-zero PerSecond takes
// one second's worth of PerSecond (at least one operation, or, for a
// bandwidth limit, at least minBandwidthBurst bytes).
type Rate struct {
	PerSecond float64
	Burst     int
}

// Limited reports whether r limits anything.
func (r Rate) Limited() bool { return r.PerSecond > 0 }

func (r Rate) opBurst() int {
	if r.Burst > 0 {
		return r.Burst
	}
	return max(1, int(math.Ceil(r.PerSecond)))
}

// minBandwidthBurst is the smallest bucket a bandwidth limit gets, so a low
// rate still moves bytes in reasonably sized reads.
const minBandwidthBurst = 64 << 10

func (r Rate) byteBurst() int {
	if r.Burst > 0 {
		return r.Burst
	}
	return max(minBandwidthBurst, int(math.Min(r.PerSecond, math.MaxInt32)))
}

// ClassLimits are the limits applied to the sources in one network class.
//
// Rates come in two scopes. The unsuffixed field is per source: every source
// address (or source prefix, see SourcePrefixV4/V6) gets its own bucket. The
// ...Class field is one bucket shared by every source in the class, which is
// what bounds a whole network no matter how many addresses it spreads over.
// Zero values mean no limit.
type ClassLimits struct {
	// Connect is how often a source may open a connection to the broker. It
	// is checked before the security handshake, so it is what bounds the
	// cryptographic work a source can make the broker do.
	Connect, ConnectClass Rate
	// Register is how often a source may register a daemon (CCB_REGISTER).
	Register, RegisterClass Rate
	// Request is how often a source may ask for a connection to a registered
	// daemon (CCB_REQUEST).
	Request, RequestClass Rate
	// ProxyConnect is how often a source may ask the outbound proxy to dial
	// a target for it (CCB_PROXY_CONNECT).
	ProxyConnect, ProxyConnectClass Rate

	// MaxPending caps the connections one source may have open that have not
	// finished their security handshake. Without it one source can fill the
	// broker's whole pending-connection allowance and lock everyone else out.
	// MaxPendingClass caps them for the whole class, so many sources in one
	// class cannot together do the same. Carrier pipes do not count toward
	// it: the carrier's own limit on pipes not yet authorized bounds them
	// broker-wide.
	MaxPending, MaxPendingClass int
	// MaxPendingPipes caps the carrier pipes (WebSocket or HTTPS) one source
	// may have open whose peers are not yet authorized. It is separate from
	// MaxPending because one carrier pipe is one inside broker, and a site
	// runs thousands of them behind one address, all reconnecting at once
	// after a broker restart.
	MaxPendingPipes int
	// PipeChurn limits how often a source's carrier pipes may close before
	// their peers are authorized. A pipe that is authorized costs nothing,
	// however often it reconnects; one that closes first spends a token,
	// and a source with none left is refused new pipes until it has one.
	// It bounds the work and the state (an HTTPS carrier session keeps its
	// ID for 30 s) that one source can make the broker spend on pipes that
	// lead nowhere. Only the per-source scope exists.
	PipeChurn Rate

	// MaxPendingBytes and MaxPendingBytesClass cap the bytes the broker holds
	// for one source's (and the whole class's) pending connections and
	// carrier pipes not yet authorized. See pending_bytes.go for what is
	// counted.
	MaxPendingBytes, MaxPendingBytesClass int64

	// MaxRegistrations caps the daemons one source (and the whole class) may
	// hold registered at once.
	MaxRegistrations, MaxRegistrationsClass int

	// MaxSplices caps the relayed connections (streaming mode or outbound
	// proxy) with an end in one source (and in the whole class).
	MaxSplices, MaxSplicesClass int

	// Bandwidth limits the bytes relayed, both directions together, for all
	// splices with an end in one source, for the whole class, and for each
	// single splice. Rates are in bytes per second; Burst is in bytes.
	Bandwidth, BandwidthClass, BandwidthSplice Rate

	// TargetRequest limits how often requests may be forwarded to one
	// registered daemon in this class (classified by the daemon's address),
	// whoever sends them. It protects the daemon, not the broker.
	TargetRequest Rate
	// TargetMaxPendingRequests caps the requests to one registered daemon
	// awaiting its answer.
	TargetMaxPendingRequests int
	// TargetMessage limits how fast the broker reads control messages
	// (heartbeats, results) from one registered daemon. Over it the broker
	// simply reads more slowly, so TCP pushes back on the daemon; nothing is
	// dropped.
	TargetMessage Rate

	// SourcePrefixV4 and SourcePrefixV6 set what counts as one source: the
	// address masked to this many bits. 0 means 32 and 64. A whole IPv6 /64
	// usually belongs to one host or one site, and an address-per-connection
	// client would otherwise get a fresh bucket every time.
	SourcePrefixV4, SourcePrefixV6 int

	// ProbeLockout scores connections that never spoke CEDAR (scanners,
	// banner grabbers, silent holders); AuthLockout scores CEDAR peers that
	// failed security. A source whose score on either reaches its
	// PenaltyBurst is refused at accept for a while. See Limits.BanMode.
	ProbeLockout, AuthLockout Lockout

	// EmptyConnectionWeight is the probe score of a connection closed before
	// it sent a byte. Load-balancer and Kubernetes TCP health checks do
	// exactly that, every few seconds, so the default is 0.
	EmptyConnectionWeight int

	// VouchTime is how long a source stays immune to lockout after its last
	// registration ends or its last authenticated command. A source holding
	// a registration is always immune. 0 turns vouching off.
	VouchTime time.Duration

	// HTTPSSessions caps the HTTPS carrier sessions one source may hold at
	// once. A source in a block that is not known starts with an allowance
	// of httpsStartAllowance (or this, if less), which doubles each time one
	// of its HTTPS sessions is authorized, halves for each hour without one,
	// and starts again when one of them fails to be authorized in time; a
	// source in a known block may hold this many (carrier_admission.go). 0
	// is no cap.
	HTTPSSessions int
}

// Lockout is one lockout track's settings for a class. The zero value
// scores nothing.
type Lockout struct {
	Enabled bool
	// PenaltyBurst is the score at which a source is locked out. The score
	// drains by one every PenaltyDecay, so a source is locked out when it
	// fails faster than that rate for long enough to fill the burst.
	PenaltyBurst int
	PenaltyDecay time.Duration
	// BanTime is how long a source's first lockout lasts. Each later one
	// doubles, up to MaxBanTime, until Limits.BanMemory passes without one.
	BanTime, MaxBanTime time.Duration
}

// BanMode is what the broker does with a source whose score reaches its
// threshold.
type BanMode string

const (
	// BanOff scores nothing.
	BanOff BanMode = "off"
	// BanObserve scores, logs and journals lockouts, and refuses nothing.
	BanObserve BanMode = "observe"
	// BanEnforce refuses a locked-out source's connections at accept.
	BanEnforce BanMode = "enforce"
)

// DefaultProbeLockout and DefaultAuthLockout are the tracks' defaults. A
// probe is strong evidence, since nothing HTCondor ships behaves like one, so
// its lockouts are long. A failed handshake is nearly always a
// misconfiguration a site fixes in minutes, so its lockouts are short.
var (
	DefaultProbeLockout = Lockout{Enabled: true, PenaltyBurst: 20, PenaltyDecay: time.Minute,
		BanTime: 10 * time.Minute, MaxBanTime: 24 * time.Hour}
	DefaultAuthLockout = Lockout{Enabled: true, PenaltyBurst: 60, PenaltyDecay: 10 * time.Second,
		BanTime: time.Minute, MaxBanTime: 15 * time.Minute}
)

// Defaults for the broker-wide lockout settings.
const (
	DefaultBanMemory        = 24 * time.Hour
	DefaultMaxBannedSources = 100000
	DefaultVouchTime        = time.Hour
)

// NetworkClass is a named set of networks that gets its own limits. Its
// networks are listed as CIDR prefixes, as autonomous system numbers, or
// both.
type NetworkClass struct {
	Name     string
	Networks []netip.Prefix
	Limits   ClassLimits
	// ASNs are origin AS numbers: a source in no class's Networks is in this
	// class if Limits.ASNTable lists one of these among the origins of the
	// most specific prefix containing it. An AS number may be in one class
	// only.
	ASNs []uint32
}

// TotalLimits apply to the broker as a whole, whatever the source.
type TotalLimits struct {
	Connect, Register, Request, ProxyConnect Rate
	MaxRegistrations, MaxSplices             int
	Bandwidth                                Rate
	// JobFlow limits what jobs' flows do of ProxyConnect, and MaxJobFlows
	// caps what they hold of MaxSplices. Whatever they say, jobs' flows get at
	// most half of each, so that the pool's own connections through the broker
	// have the rest. JobBandwidth limits what they use of Bandwidth, and is
	// the only limit on that share.
	JobFlow, JobBandwidth Rate
	MaxJobFlows           int
	// JobIdentityShare is the per cent of what jobs' flows may open and hold
	// that those sent by one authenticated identity may. 0 is no limit of the
	// kind.
	JobIdentityShare int
	// MaxPendingBytes caps the bytes held for pending connections and carrier
	// pipes not yet authorized, broker-wide. Near it, new ones are refused
	// (see pendingBytesRefuseAt).
	MaxPendingBytes int64
}

// Limits is the broker's rate-limit policy. The zero value limits nothing;
// DefaultLimits is the recommended starting point.
type Limits struct {
	// Default applies to every source in no class.
	Default ClassLimits
	// Classes are matched by longest prefix: a source belongs to the class
	// with the most specific network containing it (the first listed, on a
	// tie). A source in no class's Networks belongs to the first listed
	// class with one of its origin ASNs, and to Default if none has. A
	// class's ClassLimits are complete -- it does not inherit from Default;
	// LimitsFromConfig does that inheritance for configuration.
	Classes []NetworkClass
	Total   TotalLimits

	// ASNFiles are the prefix-to-AS files that classes with ASNs are matched
	// against. The Server loads them into ASNTable when ASNTable is nil, and
	// on SetLimits reloads them if they changed (see ASNLoader). If a reload
	// fails, the table in force stays in use. A first load that fails is an
	// error if a class lists ASNs; otherwise the Server runs without a table.
	ASNFiles []string
	// ASNTable is the prefix-to-AS table classes with ASNs are matched
	// against. Leave it nil to have the Server load ASNFiles and the files
	// ASNDownload keeps.
	ASNTable *ASNTable
	// ASNDownload has the Server download the prefix-to-AS files, and the
	// AS organizations file, itself. With ASNDownload.Prefixes on the table
	// is built from the downloaded files and ASNFiles together, and the
	// Server starts without a table when there is none yet: classes with
	// ASNs then match no source until the first download.
	ASNDownload ASNDownload

	// MaxWait is how long a register, request or proxy-connect over its rate
	// may queue for a token before it is refused. Queueing smooths a burst
	// (every daemon behind a NAT re-registering after a broker restart) into
	// the configured rate instead of failing most of it. 0 refuses at once.
	// Connections are never queued: they are refused at accept.
	MaxWait time.Duration

	// LimitLoopback applies the limits to loopback sources too. By default
	// they are exempt, as the local condor_master and tools are.
	LimitLoopback bool

	// MaxTrackedSources bounds the per-source buckets kept for each limit.
	// Beyond it, new sources share one overflow bucket per class, which only
	// ever limits them harder. 0 means DefaultMaxTrackedSources. It also
	// bounds the sources scored for lockouts; a source beyond it is not
	// scored, and so never locked out.
	MaxTrackedSources int

	// BanMode is what happens to a source whose lockout score reaches its
	// threshold. "" is BanOff.
	BanMode BanMode
	// BanMemory is how long a source's lockout count is remembered after its
	// last lockout ends. 0 means DefaultBanMemory.
	BanMemory time.Duration
	// MaxBannedSources caps the lockouts held at once. Past it a new lockout
	// is logged and not enforced. 0 means DefaultMaxBannedSources.
	MaxBannedSources int

	// UnknownShare is the per cent of a resource shared before
	// authorization that sources in blocks not known to authorize may hold
	// together once it is three quarters full (tiers.go). 0, or 100, turns
	// the tiers off.
	UnknownShare int
	// ASNShare is the per cent of a class's pending cap, and of its cap on
	// bytes held before authorization, that the unknown sources of one
	// origin ASN key may hold (tiers.go). It applies with a prefix-to-AS
	// table. 0 turns the per-ASN budgets off.
	ASNShare int
}

// DefaultMaxTrackedSources is Limits.MaxTrackedSources's default.
const DefaultMaxTrackedSources = 100000

// Defaults for the limits on what is pending.
//
// The cedar server takes at most 4096 connections pending at once
// (server.DefaultMaxPendingConnections). The default class may hold three
// quarters of them, which leaves room for classes an administrator
// configures for sources it trusts.
//
// A carrier pipe from an inside broker holds about a KiB while it registers
// with CLAIMTOBE (TestInsideBrokerPipeHoldsLittleBeforeAuthorization), plus
// its largest handshake message -- a token or an SSL certificate chain, about
// 20 KiB -- counted about twice over WebSocket (yamux's buffer and cedar's)
// and three times over HTTPS (the request body while it is read and the
// session's receive buffer, then cedar's). A source may hold 128 MiB: 1024
// pending pipes (MaxPendingPipes) each holding a 20 KiB message three times
// is 60 MiB, so every inside broker behind one site proxy reconnecting at
// once stays under it with room to spare. The default class may hold 384 MiB,
// three such sites, and the broker 512 MiB, of which the default class may
// hold three quarters. Near the class's or the broker's cap, fair share
// (pending_bytes.go) keeps a few sources at their own caps from crowding out
// the rest.
const (
	DefaultMaxPendingClass            = 3072
	DefaultMaxPendingBytes      int64 = 128 << 20
	DefaultMaxPendingBytesClass int64 = 384 << 20
	DefaultMaxPendingBytesTotal int64 = 512 << 20
)

// DefaultHTTPSSessions is the default class's ClassLimits.HTTPSSessions: an
// eighth of the broker's default HTTPS session limit, so one site behind
// one address cannot hold them all.
const DefaultHTTPSSessions = 64

// DefaultMaxPendingPipes is ClassLimits.MaxPendingPipes's default: at 2 s to
// authorize, a site of 10,000 inside brokers behind one address reconnects in
// about 20 s, against about 80 s at MaxPending's 256.
const DefaultMaxPendingPipes = 1024

// DefaultPipeChurn is ClassLimits.PipeChurn's default. A burst of 2000 is a
// fifth of a 10,000-node site closing its pipes before they are authorized
// all at once (a broker restart in the middle of a reconnect, say), and 50 a
// second is 3000 a minute, far more than such a site's nodes leave on their
// own. One source can then start at most 2000 + 30 s x 50 + 1024 pending =
// about 4500 HTTPS carrier sessions that are never authorized in the 30 s
// each one's ID is kept: under 5% of the used-ID set.
var DefaultPipeChurn = Rate{PerSecond: 50, Burst: 2000}

// Defaults for jobs' flows. Opening one costs the broker about a millisecond
// of CPU and an audit record, so 500 a second leave it most of a processor. One
// that a stalled destination backs up holds 256 KiB (the carrier's stream
// window), so 4096 hold about 1 GiB, and up to 32 MiB more for each carrier.
var DefaultJobFlow = Rate{PerSecond: 500, Burst: 2000}

const DefaultMaxJobFlows = 4096

// DefaultJobIdentityShare is TotalLimits.JobIdentityShare's default.
const DefaultJobIdentityShare = 25

// DefaultLimits returns the broker's default policy.
//
// The per-source rates are set well above what one well-behaved host does --
// an access point asking for connections to a few dozen execute points a
// second, or a host registering its handful of daemons -- and well below what
// a client stuck in a reconnect loop does, which is the traffic they exist to
// stop. Concurrency caps, class aggregates and bandwidth are left unlimited:
// their right values depend on the pool's size and network, and a wrong
// default there breaks a legitimate deployment (thousands of daemons behind
// one NAT, a private schedd whose every shadow is relayed).
func DefaultLimits() Limits {
	return Limits{
		Default: ClassLimits{
			Connect:                  Rate{PerSecond: 50, Burst: 500},
			Register:                 Rate{PerSecond: 5, Burst: 100},
			Request:                  Rate{PerSecond: 50, Burst: 500},
			ProxyConnect:             Rate{PerSecond: 20, Burst: 200},
			MaxPending:               256,
			MaxPendingClass:          DefaultMaxPendingClass,
			MaxPendingBytes:          DefaultMaxPendingBytes,
			MaxPendingBytesClass:     DefaultMaxPendingBytesClass,
			MaxPendingPipes:          DefaultMaxPendingPipes,
			PipeChurn:                DefaultPipeChurn,
			TargetRequest:            Rate{PerSecond: 20, Burst: 200},
			TargetMaxPendingRequests: 100,
			TargetMessage:            Rate{PerSecond: 50, Burst: 500},
			ProbeLockout:             DefaultProbeLockout,
			AuthLockout:              DefaultAuthLockout,
			VouchTime:                DefaultVouchTime,
			HTTPSSessions:            DefaultHTTPSSessions,
		},
		Total: TotalLimits{MaxPendingBytes: DefaultMaxPendingBytesTotal,
			JobFlow: DefaultJobFlow, MaxJobFlows: DefaultMaxJobFlows, JobIdentityShare: DefaultJobIdentityShare},
		MaxWait:      5 * time.Second,
		BanMode:      BanEnforce,
		UnknownShare: DefaultUnknownShare,
		ASNShare:     DefaultASNShare,
	}
}

// validate checks l for values that cannot be enforced.
func (l *Limits) validate() error {
	if err := l.Default.validate("default"); err != nil {
		return err
	}
	anyASN, err := l.validateClasses()
	if err != nil {
		return err
	}
	if anyASN && l.ASNTable == nil && len(l.ASNFiles) == 0 && !l.ASNDownload.Prefixes {
		return fmt.Errorf("ccbserver: network classes list ASNs, but no prefix-to-AS data is configured (%s or %s)",
			knobASNFiles, knobASNDownload)
	}
	if err := l.ASNDownload.Validate(); err != nil {
		return err
	}
	for _, r := range []Rate{l.Total.Connect, l.Total.Register, l.Total.Request, l.Total.ProxyConnect, l.Total.Bandwidth,
		l.Total.JobFlow, l.Total.JobBandwidth} {
		if err := r.validate("total"); err != nil {
			return err
		}
	}
	if !percent(l.UnknownShare) || !percent(l.ASNShare) || !percent(l.Total.JobIdentityShare) {
		return fmt.Errorf("ccbserver: the unknown, per-ASN and per-identity shares are per cent, 0 to 100")
	}
	if l.Total.MaxRegistrations < 0 || l.Total.MaxSplices < 0 || l.Total.MaxJobFlows < 0 || l.Total.MaxPendingBytes < 0 ||
		l.MaxWait < 0 || l.MaxTrackedSources < 0 ||
		l.BanMemory < 0 || l.MaxBannedSources < 0 {
		return fmt.Errorf("ccbserver: limits must not be negative")
	}
	switch l.BanMode {
	case "", BanOff, BanObserve, BanEnforce:
	default:
		return fmt.Errorf("ccbserver: ban mode %q is not enforce, observe or off", l.BanMode)
	}
	return nil
}

// validateClasses checks the network classes, and reports whether any lists
// ASNs.
func (l *Limits) validateClasses() (anyASN bool, err error) {
	seen := map[string]bool{}
	asnOwner := map[uint32]string{}
	for _, c := range l.Classes {
		if c.Name == "" {
			return false, fmt.Errorf("ccbserver: a network class has no name")
		}
		key := strings.ToUpper(c.Name)
		if seen[key] {
			return false, fmt.Errorf("ccbserver: network class %q is defined twice", c.Name)
		}
		seen[key] = true
		if key == defaultClassName {
			return false, fmt.Errorf("ccbserver: network class name %q is reserved", c.Name)
		}
		if len(c.Networks) == 0 && len(c.ASNs) == 0 {
			return false, fmt.Errorf("ccbserver: network class %q lists no networks and no ASNs", c.Name)
		}
		for _, n := range c.ASNs {
			if n == 0 {
				return false, fmt.Errorf("ccbserver: network class %q lists AS0", c.Name)
			}
			if prev, ok := asnOwner[n]; ok && prev != c.Name {
				return false, fmt.Errorf("ccbserver: AS%d is listed in network classes %s and %s; an AS may be in one class only",
					n, prev, c.Name)
			}
			asnOwner[n] = c.Name
			anyASN = true
		}
		for _, p := range c.Networks {
			if !p.IsValid() {
				return false, fmt.Errorf("ccbserver: network class %q has an invalid network", c.Name)
			}
		}
		if err := c.Limits.validate(c.Name); err != nil {
			return false, err
		}
	}
	return anyASN, nil
}

func percent(n int) bool { return n >= 0 && n <= 100 }

func (c *ClassLimits) validate(class string) error {
	for _, r := range c.rates() {
		if err := r.validate(class); err != nil {
			return err
		}
	}
	for _, n := range []int{c.MaxPending, c.MaxPendingClass, c.MaxPendingPipes, c.MaxRegistrations, c.MaxRegistrationsClass,
		c.MaxSplices, c.MaxSplicesClass, c.TargetMaxPendingRequests, c.HTTPSSessions} {
		if n < 0 {
			return fmt.Errorf("ccbserver: class %s: limits must not be negative", class)
		}
	}
	if c.MaxPendingBytes < 0 || c.MaxPendingBytesClass < 0 {
		return fmt.Errorf("ccbserver: class %s: limits must not be negative", class)
	}
	if c.SourcePrefixV4 < 0 || c.SourcePrefixV4 > 32 {
		return fmt.Errorf("ccbserver: class %s: IPv4 source prefix %d is not 0-32", class, c.SourcePrefixV4)
	}
	if c.SourcePrefixV6 < 0 || c.SourcePrefixV6 > 128 {
		return fmt.Errorf("ccbserver: class %s: IPv6 source prefix %d is not 0-128", class, c.SourcePrefixV6)
	}
	if c.EmptyConnectionWeight < 0 || c.VouchTime < 0 {
		return fmt.Errorf("ccbserver: class %s: limits must not be negative", class)
	}
	for _, t := range []struct {
		name string
		l    Lockout
	}{{"probe", c.ProbeLockout}, {"auth", c.AuthLockout}} {
		if err := t.l.validate(class, t.name); err != nil {
			return err
		}
	}
	return nil
}

func (l Lockout) validate(class, track string) error {
	if !l.Enabled {
		return nil
	}
	if l.PenaltyBurst <= 0 || l.PenaltyDecay <= 0 || l.BanTime <= 0 {
		return fmt.Errorf("ccbserver: class %s: the %s lockout's burst, decay and ban time must be positive", class, track)
	}
	if l.MaxBanTime < l.BanTime {
		return fmt.Errorf("ccbserver: class %s: the %s lockout's maximum ban time is shorter than its ban time", class, track)
	}
	return nil
}

func (c *ClassLimits) rates() []Rate {
	return []Rate{c.Connect, c.ConnectClass, c.Register, c.RegisterClass, c.Request, c.RequestClass,
		c.ProxyConnect, c.ProxyConnectClass, c.Bandwidth, c.BandwidthClass, c.BandwidthSplice,
		c.TargetRequest, c.TargetMessage, c.PipeChurn}
}

func (r Rate) validate(class string) error {
	if r.PerSecond < 0 || math.IsNaN(r.PerSecond) || math.IsInf(r.PerSecond, 0) || r.Burst < 0 {
		return fmt.Errorf("ccbserver: class %s: a rate must be a finite non-negative number", class)
	}
	return nil
}

// prefixBits returns the masks that make an address a source key.
func (c *ClassLimits) prefixBits() (v4, v6 int) {
	v4, v6 = c.SourcePrefixV4, c.SourcePrefixV6
	if v4 == 0 {
		v4 = 32
	}
	if v6 == 0 {
		v6 = 64
	}
	return v4, v6
}

// Describe renders the policy for a startup log, one line per class.
func (l *Limits) Describe() []string {
	lines := []string{"default: " + l.Default.describe()}
	for _, c := range l.Classes {
		nets := make([]string, 0, len(c.Networks)+len(c.ASNs))
		for _, n := range c.Networks {
			nets = append(nets, n.String())
		}
		for _, n := range c.ASNs {
			nets = append(nets, fmt.Sprintf("AS%d", n))
		}
		lines = append(lines, fmt.Sprintf("%s (%s): %s", c.Name, strings.Join(nets, ","), c.Limits.describe()))
	}
	if t := l.ASNTable; t != nil {
		i := t.Info()
		lines = append(lines, fmt.Sprintf("asn table: %d IPv4 and %d IPv6 prefixes, %d skipped lines, data from %s, loaded %s",
			i.PrefixesV4, i.PrefixesV6, i.Skipped, i.OldestData().UTC().Format(time.RFC3339), i.LoadedAt.UTC().Format(time.RFC3339)))
	}
	if l.ASNDownload.Active() {
		lines = append(lines, l.ASNDownload.Describe())
	}
	t := l.Total
	lines = append(lines, "total: "+joinParts(
		rateText("connect", t.Connect, false), rateText("register", t.Register, false),
		rateText("request", t.Request, false), rateText("proxy_connect", t.ProxyConnect, false),
		capText("registrations", t.MaxRegistrations), capText("splices", t.MaxSplices),
		rateText("bandwidth", t.Bandwidth, true),
		rateText("job_flow", jobRate(&t, kindProxyConnect), false), capText("job_flows", jobCap(&t, kindSplices)),
		rateText("job_flow/identity", identityRate(&t, kindProxyConnect), false),
		capText("job_flows/identity", identityCap(&t, kindSplices)),
		rateText("job_bandwidth", jobRate(&t, kindBandwidth), true), byteCapText("pending_bytes", t.MaxPendingBytes)))
	mode := l.BanMode
	if mode == "" {
		mode = BanOff
	}
	lines = append(lines, fmt.Sprintf("lockouts: mode=%s memory=%s max_banned=%d",
		mode, orDefault(l.BanMemory, DefaultBanMemory), orDefaultInt(l.MaxBannedSources, DefaultMaxBannedSources)))
	lines = append(lines, fmt.Sprintf("priorities: unknown_share=%d%% asn_share=%d%%", l.UnknownShare, l.ASNShare))
	return lines
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

func orDefaultInt(n, def int) int {
	if n <= 0 {
		return def
	}
	return n
}

func (c *ClassLimits) describe() string {
	v4, v6 := c.prefixBits()
	return joinParts(
		rateText("connect", c.Connect, false), rateText("connect/class", c.ConnectClass, false),
		rateText("register", c.Register, false), rateText("register/class", c.RegisterClass, false),
		rateText("request", c.Request, false), rateText("request/class", c.RequestClass, false),
		rateText("proxy_connect", c.ProxyConnect, false), rateText("proxy_connect/class", c.ProxyConnectClass, false),
		capText("pending", c.MaxPending), capText("pending/class", c.MaxPendingClass),
		capText("pending_pipes", c.MaxPendingPipes), rateText("pipe_churn", c.PipeChurn, false),
		byteCapText("pending_bytes", c.MaxPendingBytes), byteCapText("pending_bytes/class", c.MaxPendingBytesClass),
		capText("registrations", c.MaxRegistrations), capText("registrations/class", c.MaxRegistrationsClass),
		capText("splices", c.MaxSplices), capText("splices/class", c.MaxSplicesClass),
		capText("https_sessions", c.HTTPSSessions),
		rateText("bandwidth", c.Bandwidth, true), rateText("bandwidth/class", c.BandwidthClass, true),
		rateText("bandwidth/splice", c.BandwidthSplice, true),
		rateText("target_request", c.TargetRequest, false), capText("target_pending", c.TargetMaxPendingRequests),
		rateText("target_message", c.TargetMessage, false),
		fmt.Sprintf("source=/%d,/%d", v4, v6),
		lockoutText("probe_ban", c.ProbeLockout), lockoutText("auth_ban", c.AuthLockout),
		emptyWeightText(c), vouchText(c))
}

func lockoutText(name string, l Lockout) string {
	if !l.Enabled {
		return ""
	}
	return fmt.Sprintf("%s=%d per %s, %s..%s", name, l.PenaltyBurst, l.PenaltyDecay, l.BanTime, l.MaxBanTime)
}

func emptyWeightText(c *ClassLimits) string {
	if c.EmptyConnectionWeight == 0 {
		return ""
	}
	return fmt.Sprintf("probe_weight_empty=%d", c.EmptyConnectionWeight)
}

func vouchText(c *ClassLimits) string {
	if !c.ProbeLockout.Enabled && !c.AuthLockout.Enabled {
		return ""
	}
	return fmt.Sprintf("vouch=%s", c.VouchTime)
}

func rateText(name string, r Rate, bytes bool) string {
	if !r.Limited() {
		return ""
	}
	if bytes {
		return fmt.Sprintf("%s=%s/s burst %s", name, byteText(r.PerSecond), byteText(float64(r.byteBurst())))
	}
	return fmt.Sprintf("%s=%g/s burst %d", name, r.PerSecond, r.opBurst())
}

func capText(name string, n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf("%s<=%d", name, n)
}

func byteCapText(name string, n int64) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf("%s<=%s", name, byteText(float64(n)))
}

func byteText(b float64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.4gG", b/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.4gM", b/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.4gK", b/(1<<10))
	default:
		return fmt.Sprintf("%.4g", b)
	}
}

func joinParts(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return "unlimited"
	}
	return strings.Join(out, " ")
}
