package ccbserver

import (
	"context"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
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
	numGauges
)

var gaugeNames = [numGauges]string{
	gaugeEndpointsConnected:        "CCBEndpointsConnected",
	gaugeEndpointsRegistered:       "CCBEndpointsRegistered",
	gaugeStreamingActive:           "CCBStreamingActive",
	gaugeStreamingHandshakesActive: "CCBStreamingHandshakesActive",
	gaugeOutboundActive:            "CCBOutboundActive",
	gaugeCarriersConnected:         "CCBCarriersConnected",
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
		now:     now,
		start:   now(),
		quantum: quantum,
		ring:    make([][numStats]int64, slots),
	}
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
//     handed to the next-hop broker is forwarded; one whose target or next
//     hop could not be reached is an outbound failure; one that got as far as
//     reaching for its target succeeds or fails.
//
// A request refused before any of that (unauthorized, malformed, refused by
// a rate limit) counts in none of these.
func (b *brokerStats) requestEnded(op string, r *RequestResult) {
	if b == nil {
		return
	}
	var ids [4]statID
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
	case OpProxyConnect:
		if r.Outcome == TraceDenied {
			break
		}
		count(statOutboundRequests)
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
// its index for observeUpstream.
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
// registration seen after one was lost is a reconnect.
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
	case contact != "" && u.state != UpstreamConnected:
		if u.connected {
			u.reconnects++
			b.advanceLocked(now)
			b.addLocked(statUpstreamReconnects, 1)
		}
		u.state, u.since, u.connected = UpstreamConnected, now, true
		u.contact = contact
	case contact != "":
		u.contact = contact
	case u.state == UpstreamConnected:
		u.state, u.since, u.contact = UpstreamDisconnected, time.Time{}, ""
	}
}

// upstreamWatchInterval is how often an inside broker looks at its upstream
// registrations for the statistics.
const upstreamWatchInterval = time.Second

// watchUpstream records upstream i's registration state, read from contact
// (the contact it was assigned, "" while it is not registered), until ctx
// ends.
func (s *Server) watchUpstream(ctx context.Context, i int, contact func() string) {
	t := time.NewTicker(upstreamWatchInterval)
	defer t.Stop()
	for {
		s.stats.observeUpstream(i, contact())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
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
	for id := range numStats {
		if id != statUpstreamReconnects { // with the upstreams, below
			counter(id)
		}
	}
	for id := range numGauges {
		ad.InsertAttr(gaugeNames[id], snap.gauge[id])
		ad.InsertAttr(gaugeNames[id]+"Peak", snap.peak[id])
	}
	ad.InsertAttr("RecentStatsLifetime", int64(snap.lifetime/time.Second))

	enforced, observed := s.limits.rep.activeLockouts(time.Now())
	ad.InsertAttr("CCBLockoutsActive", int64(enforced))
	ad.InsertAttr("CCBLockoutsActiveObserved", int64(observed))
	ad.InsertAttrString("CCBLockoutMode", string(s.limits.rep.currentMode()))

	if s.cfg.OutboundNextHop != "" {
		ad.InsertAttrString("CCBOutboundNextHop", PublishableAddress(s.cfg.OutboundNextHop))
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

// PublishableAddress renders a broker address for publication, with anything
// that can carry a credential removed: the user information, query and
// fragment of a URL, and the arguments of a cmd: carrier, which keeps only
// the program's name. A Sinful, an fs: path and stdio: are kept as they are.
func PublishableAddress(addr string) string {
	addr = strings.TrimSpace(addr)
	if c, ok := strings.CutPrefix(addr, "cmd:"); ok {
		fields := strings.Fields(c)
		if len(fields) == 0 {
			return "cmd:"
		}
		return "cmd:" + filepath.Base(fields[0])
	}
	if strings.HasPrefix(addr, "fs:") || addr == "stdio:" || addr == "stdio" {
		return addr
	}
	if scheme, rest, ok := strings.Cut(addr, "://"); ok {
		u, err := url.Parse(addr)
		if err != nil || u.Host == "" {
			// Not a URL we can take apart; keep the scheme and the host part
			// after any user information, and nothing after it.
			host := rest
			if at := strings.LastIndex(host, "@"); at >= 0 {
				host = host[at+1:]
			}
			if cut := strings.IndexAny(host, "/?#"); cut >= 0 {
				host = host[:cut]
			}
			return scheme + "://" + host
		}
		u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
		return u.String()
	}
	return addr
}

// PublicAddress is the broker's externally reachable address
// (Config.PublicAddress).
func (s *Server) PublicAddress() string { return s.cfg.PublicAddress }

// Inside reports whether this is an inside broker: one with an upstream
// broker or an outbound next hop.
func (s *Server) Inside() bool { return s.cfg.Upstream != nil || s.cfg.OutboundNextHop != "" }
