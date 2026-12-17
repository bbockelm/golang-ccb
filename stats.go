package ccbserver

import (
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/addresses"

	"github.com/bbockelm/golang-ccb/asn"
)

// The broker's statistics, published in its collector ad (PublishStats).
//
// The CCB* names shared with HTCondor's own CCB server keep that server's
// meaning, so a query or dashboard written against a collector's CCB reads an
// htc-ccb ad unchanged: a counter publishes its lifetime total as <Name> and
// its count over the recent window as Recent<Name>, and a gauge publishes its
// value as <Name> and its highest value as <Name>Peak.

// statID names a counter.
type statID int

const (
	statReconnects statID = iota
	statRequests
	statRequestsNotFound
	statRequestsSucceeded
	statRequestsFailed
	statStreamingRequests
	statStreamingSessions
	statStreamingFailed
	statStreamingBytes
	statOutboundRequests
	statOutboundForwarded
	statOutboundFailed
	statOutboundSessions
	statTunnelRelays
	statTunnelRelaysFailed
	statLimitRefusals
	statLockouts
	statLockoutsObserved
	statLockoutRefusals
	statLockoutRefusalsObserved
	statUpstreamReconnects
	statTierRefusals
	statASNBudgetRefusals
	statASNBudgetShrinks
	statHTTPSAllowanceRefusals
	statHTTPSAllowanceResets
	statVPNSessions
	statVPNSessionsRefused
	statVPNFlows
	statVPNFlowsFailed
	numStats
)

var statNames = [numStats]string{
	statReconnects:              "CCBReconnects",
	statRequests:                "CCBRequests",
	statRequestsNotFound:        "CCBRequestsNotFound",
	statRequestsSucceeded:       "CCBRequestsSucceeded",
	statRequestsFailed:          "CCBRequestsFailed",
	statStreamingRequests:       "CCBStreamingRequests",
	statStreamingSessions:       "CCBStreamingSessions",
	statStreamingFailed:         "CCBStreamingFailed",
	statStreamingBytes:          "CCBStreamingBytes",
	statOutboundRequests:        "CCBOutboundRequests",
	statOutboundForwarded:       "CCBOutboundForwarded",
	statOutboundFailed:          "CCBOutboundFailed",
	statOutboundSessions:        "CCBOutboundSessions",
	statTunnelRelays:            "CCBTunnelRelays",
	statTunnelRelaysFailed:      "CCBTunnelRelaysFailed",
	statLimitRefusals:           "CCBLimitRefusals",
	statLockouts:                "CCBLockouts",
	statLockoutsObserved:        "CCBLockoutsObserved",
	statLockoutRefusals:         "CCBLockoutRefusals",
	statLockoutRefusalsObserved: "CCBLockoutRefusalsObserved",
	statUpstreamReconnects:      "CCBUpstreamReconnects",
	statTierRefusals:            "CCBUnknownShareRefusals",
	statASNBudgetRefusals:       "CCBASNBudgetRefusals",
	statASNBudgetShrinks:        "CCBASNBudgetShrinks",
	statHTTPSAllowanceRefusals:  "CCBHTTPSAllowanceRefusals",
	statHTTPSAllowanceResets:    "CCBHTTPSAllowanceResets",
	statVPNSessions:             "CCBVPNSessions",
	statVPNSessionsRefused:      "CCBVPNSessionsRefused",
	statVPNFlows:                "CCBVPNFlows",
	statVPNFlowsFailed:          "CCBVPNFlowsFailed",
}

// gaugeID names a gauge.
type gaugeID int

const (
	gaugeEndpointsConnected gaugeID = iota
	gaugeEndpointsRegistered
	gaugeStreamingActive
	gaugeStreamingHandshakesActive
	gaugeOutboundActive
	gaugeCarriersConnected
	gaugePendingBytes
	gaugeVPNSessionsActive
	numGauges
)

var gaugeNames = [numGauges]string{
	gaugeEndpointsConnected:        "CCBEndpointsConnected",
	gaugeEndpointsRegistered:       "CCBEndpointsRegistered",
	gaugeStreamingActive:           "CCBStreamingActive",
	gaugeStreamingHandshakesActive: "CCBStreamingHandshakesActive",
	gaugeOutboundActive:            "CCBOutboundActive",
	gaugeCarriersConnected:         "CCBCarriersConnected",
	gaugePendingBytes:              "CCBPendingBytes",
	gaugeVPNSessionsActive:         "CCBVPNSessionsActive",
}

// The recent window's defaults, HTCondor's STATISTICS_WINDOW_SECONDS and
// STATISTICS_WINDOW_QUANTUM.
const (
	DefaultStatsWindow  = 1200 * time.Second
	DefaultStatsQuantum = 240 * time.Second
)

// Upstream registration states, for an upstream's State.
const (
	UpstreamConnecting   = "Connecting"
	UpstreamConnected    = "Connected"
	UpstreamDisconnected = "Disconnected"
)

// brokerStats holds the counters and gauges. Every method is safe on a nil
// *brokerStats and does nothing.
//
// A counter's recent value is kept as HTCondor's stats_entry_recent keeps it:
// a ring of one slot per quantum, the current slot accumulating, so the recent
// value covers the current partial quantum and the window's full ones before
// it.
type brokerStats struct {
	now     func() time.Time
	start   time.Time
	quantum time.Duration
	// bytesEvery is how often a running relay adds the bytes it has moved
	// to CCBStreamingBytes.
	bytesEvery time.Duration

	mu    sync.Mutex
	slot  int64 // quanta since start that the head slot stands for
	head  int
	ring  [][numStats]int64
	total [numStats]int64
	gauge [numGauges]int64
	peak  [numGauges]int64

	upstreams []upstreamStat
}

// upstreamStat is one upstream registration as the broker has seen it.
type upstreamStat struct {
	addr       string // publishable: no credentials
	state      string
	since      time.Time // when the current registration was seen
	contact    string
	reconnects int64
	connected  bool // has ever been registered
}

func newBrokerStats(window, quantum time.Duration, now func() time.Time) *brokerStats {
	if quantum <= 0 {
		quantum = DefaultStatsQuantum
	}
	if window <= 0 {
		window = DefaultStatsWindow
	}
	window = max(window, quantum)
	if now == nil {
		now = time.Now
	}
	slots := int((window + quantum - 1) / quantum)
	return &brokerStats{
		now:        now,
		start:      now(),
		quantum:    quantum,
		bytesEvery: min(defaultBytesEvery, quantum),
		ring:       make([][numStats]int64, slots),
	}
}

// defaultBytesEvery is how often a running relay adds the bytes it has moved
// to CCBStreamingBytes.
const defaultBytesEvery = 10 * time.Second

// countBytes adds the bytes counted in each of dirs to CCBStreamingBytes
// every bytesEvery until done is closed, and once more then. The returned
// channel is closed after that last count.
func (b *brokerStats) countBytes(done <-chan struct{}, dirs ...*atomic.Int64) <-chan struct{} {
	counted := make(chan struct{})
	if b == nil {
		close(counted)
		return counted
	}
	go func() {
		defer close(counted)
		var added int64
		flush := func() {
			var sum int64
			for _, d := range dirs {
				sum += d.Load()
			}
			b.add(statStreamingBytes, sum-added)
			added = sum
		}
		tick := time.NewTicker(b.bytesEvery)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				flush()
			case <-done:
				flush()
				return
			}
		}
	}()
	return counted
}

// advanceLocked moves the head to the quantum now falls in, clearing the
// slots it passes.
func (b *brokerStats) advanceLocked(now time.Time) {
	cur := int64(now.Sub(b.start) / b.quantum)
	steps := cur - b.slot
	if steps <= 0 {
		return
	}
	b.slot = cur
	if steps >= int64(len(b.ring)) {
		clear(b.ring)
		return
	}
	for range steps {
		b.head = (b.head + 1) % len(b.ring)
		b.ring[b.head] = [numStats]int64{}
	}
}

// add counts n against id.
func (b *brokerStats) add(id statID, n int64) {
	if b == nil || n == 0 {
		return
	}
	b.mu.Lock()
	b.advanceLocked(b.now())
	b.addLocked(id, n)
	b.mu.Unlock()
}

// addLocked counts n against id in the head slot, which advanceLocked has
// brought up to date.
func (b *brokerStats) addLocked(id statID, n int64) {
	b.total[id] += n
	b.ring[b.head][id] += n
}

func (b *brokerStats) inc(id statID) { b.add(id, 1) }

// gaugeAdd moves a gauge by delta, recording a new peak.
func (b *brokerStats) gaugeAdd(id gaugeID, delta int64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.setGaugeLocked(id, b.gauge[id]+delta)
	b.mu.Unlock()
}

// gaugeSet sets a gauge, recording a new peak.
func (b *brokerStats) gaugeSet(id gaugeID, v int64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.setGaugeLocked(id, v)
	b.mu.Unlock()
}

func (b *brokerStats) setGaugeLocked(id gaugeID, v int64) {
	b.gauge[id] = v
	b.peak[id] = max(b.peak[id], v)
}

// requestEnded counts a request that has been answered, by what kind of
// request it was (op), how far it got and how it ended (r), with the meaning
// HTCondor's CCB server gives each counter:
//
//   - CCB_REQUEST: one naming a ccbid nothing is registered under is a
//     request not found; one passed to its target is a request in standard
//     mode and a streaming request in proxy mode, and then succeeds or fails.
//   - An inbound relay hop: one whose route names nothing registered here, or
//     no route at all, is a failed tunnel relay; one passed to its next hop
//     is a tunnel relay and a streaming request, and succeeds or fails.
//   - CCB_PROXY_CONNECT: every authorized one is an outbound request; one
//     whose target this broker does not permit is that alone; one handed to
//     the next-hop broker is forwarded; one whose target or next hop could
//     not be reached is an outbound failure; one that got as far as reaching
//     for its target succeeds or fails.
//   - A job's flow, here or in a CCB_PROXY_CONNECT from another broker's VPN:
//     counted as a VPN flow as well, which may have failed.
//
// A request refused before its target is found, or for CCB_PROXY_CONNECT
// dialed (unauthorized, malformed, refused by a connection or command
// limit), counts in none of the request counters but CCBOutboundRequests;
// one a limit refuses after that (a per-target or relay limit) fails.
func (b *brokerStats) requestEnded(op string, r *RequestResult) {
	if b == nil {
		return
	}
	var ids [6]statID
	n := 0
	count := func(id statID) { ids[n] = id; n++ }
	outcome := func() {
		if r.Outcome == TraceOK {
			count(statRequestsSucceeded)
		} else {
			count(statRequestsFailed)
		}
	}
	switch op {
	case OpRequest:
		switch {
		case r.Outcome == TraceNoTarget:
			count(statRequests)
			count(statRequestsNotFound)
		case r.Mode == ModeStandard:
			count(statRequests)
			outcome()
		case r.Mode == ModeProxy:
			count(statStreamingRequests)
			outcome()
		}
	case OpInboundRelay:
		switch {
		case r.Outcome == TraceNoTarget || r.Outcome == TraceBadRequest:
			count(statTunnelRelaysFailed)
		case r.Mode == ModeProxy:
			count(statTunnelRelays)
			count(statStreamingRequests)
			outcome()
		}
	case OpJobFlow:
		outcome()
	case OpProxyConnect:
		if r.Outcome == TraceDenied {
			break
		}
		count(statOutboundRequests)
		if r.targetRefused {
			break
		}
		if r.Transport == TransportNextHop {
			count(statOutboundForwarded)
		}
		if r.Outcome == TraceUnreachable {
			count(statOutboundFailed)
		}
		if r.Transport != "" {
			outcome()
		}
	}
	if r.jobFlow {
		count(statVPNFlows)
		if r.Outcome != TraceOK {
			count(statVPNFlowsFailed)
		}
	}
	if n == 0 {
		return
	}
	b.mu.Lock()
	b.advanceLocked(b.now())
	for _, id := range ids[:n] {
		b.addLocked(id, 1)
	}
	b.mu.Unlock()
}

// relayStarted and relayEnded count a splice: its start, and how it ended
// (ok is a clean close in both directions). outbound marks the relay of a
// CCB_PROXY_CONNECT, which is also counted on its own.
func (b *brokerStats) relayStarted(outbound bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.advanceLocked(b.now())
	b.addLocked(statStreamingSessions, 1)
	b.setGaugeLocked(gaugeStreamingActive, b.gauge[gaugeStreamingActive]+1)
	if outbound {
		b.addLocked(statOutboundSessions, 1)
		b.setGaugeLocked(gaugeOutboundActive, b.gauge[gaugeOutboundActive]+1)
	}
}

func (b *brokerStats) relayEnded(outbound, ok bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.advanceLocked(b.now())
	if !ok {
		b.addLocked(statStreamingFailed, 1)
	}
	b.setGaugeLocked(gaugeStreamingActive, b.gauge[gaugeStreamingActive]-1)
	if outbound {
		b.setGaugeLocked(gaugeOutboundActive, b.gauge[gaugeOutboundActive]-1)
	}
}

// statsSnapshot is the counters and gauges at one moment.
type statsSnapshot struct {
	total    [numStats]int64
	recent   [numStats]int64
	gauge    [numGauges]int64
	peak     [numGauges]int64
	lifetime time.Duration // how long the recent values cover
	ups      []upstreamStat
}

func (b *brokerStats) snapshot() statsSnapshot {
	var s statsSnapshot
	if b == nil {
		return s
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.advanceLocked(now)
	s.total, s.gauge, s.peak = b.total, b.gauge, b.peak
	for _, slot := range b.ring {
		for id, v := range slot {
			s.recent[id] += v
		}
	}
	window := b.quantum * time.Duration(len(b.ring))
	s.lifetime = min(now.Sub(b.start), window)
	s.ups = append([]upstreamStat(nil), b.upstreams...)
	return s
}

// addUpstream starts tracking an upstream registration to addr and returns
// its index for observeUpstream, which the upstream's watcher calls as it
// samples the registration.
func (b *brokerStats) addUpstream(addr string) int {
	if b == nil {
		return -1
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.upstreams = append(b.upstreams, upstreamStat{addr: PublishableAddress(addr), state: UpstreamConnecting})
	return len(b.upstreams) - 1
}

// observeUpstream records what upstream i's registration looks like now:
// registered under contact, or not registered when contact is "". A
// registration seen after one was lost, or under a new contact, is a
// reconnect.
func (b *brokerStats) observeUpstream(i int, contact string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if i < 0 || i >= len(b.upstreams) {
		return
	}
	now := b.now()
	u := &b.upstreams[i]
	switch {
	case contact != "" && (u.state != UpstreamConnected || contact != u.contact):
		if u.connected {
			u.reconnects++
			b.advanceLocked(now)
			b.addLocked(statUpstreamReconnects, 1)
		}
		u.state, u.since, u.connected = UpstreamConnected, now, true
		u.contact = contact
	case contact != "":
	case u.state == UpstreamConnected:
		u.state, u.since, u.contact = UpstreamDisconnected, time.Time{}, ""
	}
}

// activeLockouts counts the lockouts in force: enforced, and those observe
// mode is only reporting.
func (r *reputation) activeLockouts(now time.Time) (enforced, observed int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, b := range r.bans {
		if !now.Before(b.until) {
			continue
		}
		if b.observed {
			observed++
		} else {
			enforced++
		}
	}
	return enforced, observed
}

// currentMode is the lockout mode in force.
func (r *reputation) currentMode() BanMode {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mode()
}

// PublishStats adds the broker's statistics to ad: the counters and gauges
// above, the source lockouts in force, and, for an inside broker, the state
// of its upstream registrations and its outbound next hop. Addresses are
// published without credentials.
func (s *Server) PublishStats(ad *classad.ClassAd) {
	snap := s.stats.snapshot()
	counter := func(id statID) {
		ad.InsertAttr(statNames[id], snap.total[id])
		ad.InsertAttr("Recent"+statNames[id], snap.recent[id])
	}
	vpn := s.cfg.VPNExit || s.jobNet.Load() != nil
	for id := range numStats {
		switch {
		case id == statUpstreamReconnects: // with the upstreams, below
		case !vpn && id >= statVPNSessions && id <= statVPNFlowsFailed:
		default:
			counter(id)
		}
	}
	for id := range numGauges {
		if !vpn && id == gaugeVPNSessionsActive {
			continue
		}
		ad.InsertAttr(gaugeNames[id], snap.gauge[id])
		ad.InsertAttr(gaugeNames[id]+"Peak", snap.peak[id])
	}
	ad.InsertAttr("RecentStatsLifetime", int64(snap.lifetime/time.Second))

	enforced, observed := s.limits.rep.activeLockouts(time.Now())
	ad.InsertAttr("CCBLockoutsActive", int64(enforced))
	ad.InsertAttr("CCBLockoutsActiveObserved", int64(observed))
	ad.InsertAttrString("CCBLockoutMode", string(s.limits.rep.currentMode()))
	s.publishASNTable(ad)
	s.publishPriorities(ad)
	s.publishWebTransport(ad)

	if hops := s.cfg.nextHops(); len(hops) > 0 {
		pub := make([]string, len(hops))
		for i, h := range hops {
			pub[i] = PublishableAddress(h)
		}
		ad.InsertAttrString("CCBOutboundNextHop", strings.Join(pub, ", "))
	}
	if len(snap.ups) == 0 {
		return
	}
	connected := 0
	list := make([]*classad.ClassAd, 0, len(snap.ups))
	for _, u := range snap.ups {
		e := classad.New()
		e.InsertAttrString("Address", u.addr)
		e.InsertAttrString("State", u.state)
		e.InsertAttr("Reconnects", u.reconnects)
		if u.state == UpstreamConnected {
			connected++
			e.InsertAttr("ConnectedSince", u.since.Unix())
			e.InsertAttrString("Contact", u.contact)
		}
		list = append(list, e)
	}
	counter(statUpstreamReconnects)
	ad.InsertAttr("CCBUpstreamsConfigured", int64(len(snap.ups)))
	ad.InsertAttr("CCBUpstreamsConnected", int64(connected))
	classad.InsertAttrList(ad, "CCBUpstreams", list)
}

// publishASNTable describes the prefix-to-AS table in use, and counts the
// loads that failed, when CCB_LIMIT_ASN_FILES is set, the files are
// downloaded, or a table is in use; and the AS organizations table and the
// downloads, when there are any.
func (s *Server) publishASNTable(ad *classad.ClassAd) {
	p := s.limits.policy()
	if p == nil {
		return
	}
	s.publishASNDownload(ad, p.limits.ASNDownload)
	if p.limits.ASNTable == nil && len(p.limits.ASNFiles) == 0 && !p.limits.ASNDownload.Prefixes {
		return
	}
	ad.InsertAttr("CCBASNTableLoadFailures", s.asnFailures.Load())
	t := p.limits.ASNTable
	if t == nil {
		return
	}
	i := t.Info()
	ad.InsertAttr("CCBASNTablePrefixesV4", int64(i.PrefixesV4))
	ad.InsertAttr("CCBASNTablePrefixesV6", int64(i.PrefixesV6))
	ad.InsertAttr("CCBASNTableSkippedLines", int64(i.Skipped))
	if !i.LoadedAt.IsZero() {
		ad.InsertAttr("CCBASNTableLoadTime", i.LoadedAt.Unix())
	}
	if d := i.OldestData(); !d.IsZero() {
		ad.InsertAttr("CCBASNTableDataTime", d.Unix())
	}
}

// PublishableAddress renders a broker address for publication, keeping only
// what cannot carry a credential: a URL becomes its scheme, host and port; a
// cmd: carrier the name of its program; a Sinful, a host:port, an fs: path
// and stdio: are kept as they are. An address that is none of these cleanly
// is published as its scheme alone, or as "".
func PublishableAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	if c, ok := strings.CutPrefix(addr, "cmd:"); ok {
		for _, f := range strings.Fields(c) {
			if !isEnvAssignment(f) {
				return "cmd:" + filepath.Base(f)
			}
		}
		return "cmd:"
	}
	if strings.HasPrefix(addr, "fs:") || addr == "stdio:" || addr == "stdio" {
		return addr
	}
	if scheme, rest, ok := strings.Cut(addr, "://"); ok {
		u, err := url.Parse(addr)
		if err != nil || u.Host == "" || u.Opaque != "" ||
			(u.User == nil && strings.Contains(rest, "@")) {
			return scheme + "://"
		}
		return u.Scheme + "://" + u.Host
	}
	if strings.Contains(addr, "@") {
		return ""
	}
	if _, err := addresses.ParseSinful(addr); err == nil && strings.HasPrefix(addr, "<") {
		return addr
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return ""
}

// isEnvAssignment reports whether a command-line word is a NAME=value
// environment assignment, as a shell or env(1) takes before the program.
func isEnvAssignment(w string) bool {
	name, _, ok := strings.Cut(w, "=")
	if !ok || name == "" {
		return false
	}
	for i, r := range name {
		if r != '_' && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// PublicAddress is the broker's externally reachable address
// (Config.PublicAddress).
func (s *Server) PublicAddress() string { return s.cfg.PublicAddress }

// Inside reports whether this is an inside broker: one with an upstream
// broker or an outbound next hop (Config.Inside).
func (s *Server) Inside() bool { return s.cfg.Inside() }

// Inside reports whether c describes an inside broker: one with an
// upstream broker or an outbound next hop, in either of its spellings.
func (c *Config) Inside() bool { return c.Upstream != nil || len(c.nextHops()) > 0 }

// publishASNDownload describes the AS organizations table and the
// downloads.
func (s *Server) publishASNDownload(ad *classad.ClassAd, d ASNDownload) {
	unix := func(name string, t time.Time) {
		if !t.IsZero() {
			ad.InsertAttr(name, t.Unix())
		}
	}
	if d.Orgs {
		ad.InsertAttr("CCBASNOrgTableLoadFailures", s.asnOrgFailures.Load())
		if t := s.limits.rep.orgs.Load(); t != nil {
			i := t.Info()
			ad.InsertAttr("CCBASNOrgTableASNs", int64(i.ASNs))
			unix("CCBASNOrgTableDataTime", i.File.ModTime)
			unix("CCBASNOrgTableLoadTime", i.LoadedAt)
		}
	}
	dl := s.asnDL.Load()
	if dl == nil {
		return
	}
	st := dl.Status()
	for _, j := range []struct{ job, prefix string }{
		{asn.JobPrefixes, "CCBASNDownload"}, {asn.JobOrgs, "CCBASNOrgDownload"}} {
		js, ok := st.Jobs[j.job]
		if !ok {
			continue
		}
		unix(j.prefix+"LastAttempt", js.LastAttempt)
		unix(j.prefix+"LastSuccess", js.LastSuccess)
		unix(j.prefix+"NextAttempt", js.Next)
		ad.InsertAttr(j.prefix+"Failures", int64(js.Failures))
	}
	for _, f := range []struct{ key, name, time string }{
		{asn.DatasetV4, "CCBASNDownloadFileV4", "CCBASNDownloadFileTimeV4"},
		{asn.DatasetV6, "CCBASNDownloadFileV6", "CCBASNDownloadFileTimeV6"},
		{asn.DatasetOrg, "CCBASNOrgDownloadFile", "CCBASNOrgDownloadFileTime"},
	} {
		if fs, ok := st.Files[f.key]; ok {
			ad.InsertAttrString(f.name, fs.Source)
			unix(f.time, fs.Generated)
		}
	}
}
