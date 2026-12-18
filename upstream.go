package ccbserver

import (
	"context"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/htcondor/cedar/ccb"
	cedarserver "github.com/htcondor/cedar/server"
)

// defaultSettleTime is how long WaitTunnelReady waits, once one upstream has
// registered, for the others (UpstreamConfig.SettleTime).
const defaultSettleTime = 10 * time.Second

// carrierReconnectInterval is the ReconnectInterval of an upstream
// registration over a carrier when none is configured. With cedar's 60 s, the
// retries after an outside broker restarts wait up to a minute each once two
// have failed, and a restart (a new pod that must pass its readiness check)
// outlasts two. A broker over its limits answers a carrier with a Retry-After,
// which the carrier waits out: the broker, not this interval, spreads out a
// pool that reconnects at once.
const carrierReconnectInterval = 10 * time.Second

// hopPollInterval is how often an upstream registration's state is sampled.
// The cedar listener offers no notification, and a contact is assigned once
// and kept across reconnects, so this governs only how promptly the status
// snapshot and the outbound hop preference notice a dropped registration.
const hopPollInterval = 250 * time.Millisecond

// brokers returns the configured upstream addresses, BrokerAddrs then
// BrokerAddr.
func (u *UpstreamConfig) brokers() []string {
	out := append([]string{}, u.BrokerAddrs...)
	if u.BrokerAddr != "" {
		out = append(out, u.BrokerAddr)
	}
	return out
}

func (u *UpstreamConfig) settleTime() time.Duration {
	if u.SettleTime > 0 {
		return u.SettleTime
	}
	return defaultSettleTime
}

// nextHops returns the configured outbound next hops, OutboundNextHops then
// OutboundNextHop.
func (c *Config) nextHops() []string {
	out := append([]string{}, c.OutboundNextHops...)
	if c.OutboundNextHop != "" {
		out = append(out, c.OutboundNextHop)
	}
	return out
}

// SplitNextHops splits a CCB_OUTBOUND_NEXT_HOP value into its next hops.
// Entries are separated by commas or whitespace. An entry that starts with
// "cmd:" (a command line) or "fs:" (a path) may contain either, so it runs to
// the end of the value: it is the last entry.
func SplitNextHops(v string) []string {
	var out []string
	rest := strings.TrimSpace(v)
	for rest != "" {
		if strings.HasPrefix(rest, "cmd:") || strings.HasPrefix(rest, "fs:") {
			out = append(out, rest)
			break
		}
		end := strings.IndexFunc(rest, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n'
		})
		if end < 0 {
			out = append(out, rest)
			break
		}
		if end > 0 {
			out = append(out, rest[:end])
		}
		rest = strings.TrimLeft(rest[end:], ", \t\n")
	}
	return out
}

// upstreamHop is one upstream registration of an inside CCB.
type upstreamHop struct {
	addr string
	lis  *ccb.Listener
	stat int // this upstream's index in the broker's statistics

	mu             sync.Mutex
	contact        string // the last contact this upstream assigned; kept while it is down
	registered     bool
	connectedSince time.Time
	registrations  int
}

// UpstreamStatus is a snapshot of one upstream registration of an inside CCB.
type UpstreamStatus struct {
	// NextHop is the upstream's address as configured.
	NextHop string
	// State is UpstreamConnecting, UpstreamConnected or UpstreamDisconnected,
	// as in the collector ad.
	State string
	// Contact is the tunnel contact the upstream last assigned ("" before
	// the first registration). It is kept while the registration is down.
	Contact string
	// ConnectedSince is when the current registration came up; zero unless
	// State is UpstreamConnected.
	ConnectedSince time.Time
	// Reconnects counts registrations after the first.
	Reconnects int
}

func (h *upstreamHop) status() UpstreamStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := UpstreamStatus{NextHop: h.addr, Contact: h.contact}
	switch {
	case h.registered:
		st.State = UpstreamConnected
		st.ConnectedSince = h.connectedSince
	case h.contact != "":
		st.State = UpstreamDisconnected
	default:
		st.State = UpstreamConnecting
	}
	if h.registrations > 1 {
		st.Reconnects = h.registrations - 1
	}
	return st
}

// UpstreamStatus returns a snapshot of each upstream registration, in
// configured order; nil for a broker with no upstream.
func (s *Server) UpstreamStatus() []UpstreamStatus {
	out := make([]UpstreamStatus, 0, len(s.hops))
	for _, h := range s.hops {
		out = append(out, h.status())
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// hopUp reports whether the upstream registered at addr is up. An address
// with no upstream registration (an outbound-only next hop) counts as up:
// nothing says otherwise.
func (s *Server) hopUp(addr string) bool {
	for _, h := range s.hops {
		if h.addr == addr {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.registered
		}
	}
	return true
}

// handleGetTunnelAddress serves CCB_GET_TUNNEL_ADDRESS: a master (off-host CCB,
// Model 2) asks this inside CCB for its derived tunnel address (§4.5). Replies
// {Result:true, CCBAddress:<outside>#<inside_id>} once tunnel-ready
// (WaitTunnelReady), else {Result:false}. With several upstreams CCBAddress lists one contact per
// upstream, separated by spaces. Authenticated at DAEMON.
func (s *Server) handleGetTunnelAddress(ctx context.Context, c *cedarserver.Conn) error {
	if err := s.authorize(c, ccb.CommandGetTunnelAddress); err != nil {
		s.log.Warn("get-tunnel-address denied", "remote", c.RemoteAddr, "error", err)
		_ = ccb.WriteControlAd(ctx, c.Stream, ccb.NewAd(map[string]any{
			ccb.AttrResult:      false,
			ccb.AttrErrorString: "authorization denied",
		}))
		return nil
	}
	// The request carries {Subsys} (debugging); read and ignore its contents.
	if _, err := ccb.ReadControlAd(ctx, c.Stream); err != nil {
		return err
	}
	// Answer only once tunnel-ready, as registrations and the ready file do:
	// before that the list may lack an upstream.
	tc := ""
	if s.isTunnelReady() {
		tc = s.TunnelContact()
	}
	if tc == "" {
		return ccb.WriteControlAd(ctx, c.Stream, ccb.NewAd(map[string]any{
			ccb.AttrResult:      false,
			ccb.AttrErrorString: "CCB has no tunnel address yet (not registered upstream)",
		}))
	}
	return ccb.WriteControlAd(ctx, c.Stream, ccb.NewAd(map[string]any{
		ccb.AttrResult:     true,
		ccb.AttrCCBAddress: tc,
	}))
}

// startUpstream registers this inside CCB with each of its upstream (outside)
// CCBs and feeds the sockets those brokers reverse-connect down into this
// server's own command loop -- so a client rendezvousing a local registrant
// through an upstream has its next-hop CCB_REQUEST processed here (recursive
// streaming proxy, §4.4). The contact each registration yields becomes one of
// this CCB's tunnel contacts (the broker prefixes for stamping local
// registrants).
func (s *Server) startUpstream(ctx context.Context) {
	for _, h := range s.hops {
		h.lis = s.newUpstreamListener(ctx, h.addr)
		go func() { _ = h.lis.Run(ctx) }()
		h.stat = s.stats.addUpstream(h.addr)
		go s.watchHop(ctx, h)
	}
}

func (s *Server) newUpstreamListener(ctx context.Context, addr string) *ccb.Listener {
	up := s.cfg.Upstream
	// When the upstream link is a carrier (e.g. fs:<dir>), register and service
	// reverse-connects over that carrier's pipe instead of TCP.
	var upDial ccb.BrokerDialer
	reconnect := up.ReconnectInterval
	if cc := s.carrierFor(addr); cc != nil {
		upDial = cc.dial
		if reconnect == 0 {
			reconnect = carrierReconnectInterval
		}
	}
	var traceRC func(context.Context, ccb.TracedReverseConnect) func(ccb.ReverseConnectResult)
	if s.cfg.Tracing != nil {
		traceRC = s.cfg.Tracing.ReverseConnect
	}
	return ccb.NewListener(ccb.ListenerConfig{
		TraceReverseConnect: traceRC,
		BrokerAddr:          addr,
		Security:            up.Security,
		Name:                "ccb-inside " + s.cfg.PublicAddress,
		HeartbeatInterval:   up.HeartbeatInterval,
		ReconnectInterval:   reconnect,
		Dial:                upDial,
		DialControl:         s.cfg.DialControl,
		Handler: func(conn net.Conn, meta ccb.InboundMeta) {
			// The upstream broker may have forwarded its own span with the
			// request (CCBTraceParent). It came over the registration this
			// broker chose to make, so it is the parent of a relay hop when
			// that connection is encrypted, and a link otherwise.
			// A forwarded inbound rendezvous arrived over our upstream registration.
			// If it carries a route, the outer broker is asking us -- as a trusted
			// downstream CCB -- to relay to the next hop directly (recursive inbound
			// tunnel, §4.4); splice without re-authenticating the client. Otherwise
			// serve it as our own broker so the client's next-hop CCB_REQUEST (for a
			// local registrant) is dispatched here.
			if meta.Route != "" {
				s.limits.trust(conn)
				defer s.limits.untrust(conn)
				s.startInboundRelay(s.remoteTrace(ctx, meta.Trace, meta.TraceProtected), conn, meta)
				return
			}
			// A connection the upstream broker forwarded down our own
			// registration: that broker applied its limits to whoever asked.
			//
			// The client's CCB_REQUEST that follows runs its own handshake,
			// whose trace context is the command's parent. The upstream
			// broker's span is only a link on it, never a second parent.
			s.limits.trust(conn)
			defer s.limits.untrust(conn)
			_ = s.srv.ServeConn(s.remoteTrace(ctx, meta.Trace, false), conn)
		},
	})
}

// watchHop follows one upstream registration: its state for UpstreamStatus
// and hopUp, and the contact it assigns, which is published as one of this
// CCB's tunnel contacts.
func (s *Server) watchHop(ctx context.Context, h *upstreamHop) {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	fast := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		c := h.lis.Contact()
		h.mu.Lock()
		up := c != ""
		changed := up && c != h.contact
		replaced := changed && h.contact != ""
		resumed, dropped := false, false
		switch {
		case up && !h.registered:
			h.registered = true
			h.connectedSince = time.Now()
			h.registrations++
			resumed = !changed
		case !up && h.registered:
			h.registered = false
			h.connectedSince = time.Time{}
			dropped = true
		}
		if changed {
			h.contact = c
		}
		h.mu.Unlock()
		s.stats.observeUpstream(h.stat, c)
		if dropped {
			s.log.Warn("upstream registration dropped; reconnecting", "upstream", h.addr)
		}
		if resumed {
			s.log.Info("upstream registration resumed", "upstream", h.addr, "tunnel_contact", c)
		}
		if changed {
			if replaced {
				s.log.Warn("upstream assigned this CCB a new tunnel contact; registrants that registered before keep the old one for this upstream",
					"upstream", h.addr, "tunnel_contact", c)
			} else {
				s.log.Info("inside CCB registered upstream", "tunnel_contact", c, "upstream", h.addr)
			}
			s.publishTunnelContacts(ctx)
		}
		if fast && up {
			// Registered: from here on only the status needs sampling.
			fast = false
			tick.Reset(hopPollInterval)
		}
	}
}

// publishTunnelContacts recomputes this CCB's tunnel contacts from its
// upstreams, in configured order, and acts on the change: the ready file is
// rewritten, and WaitTunnelReady is released once every upstream has
// registered, or SettleTime after the first did.
func (s *Server) publishTunnelContacts(ctx context.Context) {
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	var tcs []string
	known := 0
	for _, h := range s.hops {
		h.mu.Lock()
		c := h.contact
		h.mu.Unlock()
		if c == "" {
			continue
		}
		known++
		// An upstream that is itself an inside CCB with several upstreams
		// hands out a list; each entry is a path of its own.
		tcs = append(tcs, strings.Fields(c)...)
	}
	if old := s.tunnelContacts.Load(); old != nil && slices.Equal(*old, tcs) {
		return
	}
	s.tunnelContacts.Store(&tcs)
	if len(tcs) == 0 {
		return
	}
	select {
	case <-s.tunnelReady:
		// Already ready: keep the ready file current.
		s.writeReadyFile(strings.Join(tcs, " "))
		return
	default:
	}
	if known == len(s.hops) {
		s.markTunnelReady()
		return
	}
	s.settleOnce.Do(func() {
		settle := s.cfg.Upstream.settleTime()
		go func() {
			t := time.NewTimer(settle)
			defer t.Stop()
			select {
			case <-t.C:
				s.tunnelMu.Lock()
				defer s.tunnelMu.Unlock()
				s.markTunnelReady()
			case <-s.tunnelReady:
			case <-ctx.Done():
			}
		}()
	})
}

// markTunnelReady releases WaitTunnelReady and writes the ready file. The
// caller holds tunnelMu.
// isTunnelReady reports whether WaitTunnelReady would return now.
func (s *Server) isTunnelReady() bool {
	if s.tunnelReady == nil {
		return false
	}
	select {
	case <-s.tunnelReady:
		return true
	default:
		return false
	}
}

func (s *Server) markTunnelReady() {
	s.tunnelReadyOnce.Do(func() {
		tc := s.TunnelContact()
		s.writeReadyFile(tc)
		close(s.tunnelReady)
		s.log.Info("inside CCB tunnel-ready", "tunnel_contacts", tc)
	})
}

// writeReadyFile atomically writes the derived tunnel contacts to the
// configured readiness file (Model 1 barrier), if any. Best-effort: a failure
// is logged, not fatal (the tunnel is up regardless; only the master's
// file-based wait is affected).
func (s *Server) writeReadyFile(contact string) {
	f := s.cfg.Upstream.ReadyFile
	if f == "" {
		return
	}
	tmp := f + ".tmp"
	if err := os.WriteFile(tmp, []byte(contact+"\n"), 0o644); err != nil {
		s.log.Warn("failed to write tunnel ready file", "file", f, "error", err)
		return
	}
	if err := os.Rename(tmp, f); err != nil {
		s.log.Warn("failed to install tunnel ready file", "file", f, "error", err)
		_ = os.Remove(tmp)
		return
	}
	s.log.Info("wrote tunnel ready file", "file", f, "tunnel_contact", contact)
}

// TunnelContacts returns this inside CCB's own contacts via its upstreams
// ("<outside>#<id>"), one per upstream that has registered it, in configured
// order; nil if not an inside CCB or not yet registered upstream. An
// upstream's contact stays in the list while its registration is down: the
// upstream preserves it when the registration resumes.
func (s *Server) TunnelContacts() []string {
	if tcs := s.tunnelContacts.Load(); tcs != nil {
		return *tcs
	}
	return nil
}

// TunnelContact returns TunnelContacts separated by spaces ("<outside>#<id>"
// for a single upstream), or "" if not an inside CCB / not yet registered
// upstream.
func (s *Server) TunnelContact() string {
	return strings.Join(s.TunnelContacts(), " ")
}

// WaitTunnelReady blocks until this inside CCB has registered with every
// upstream, or with at least one for Upstream.SettleTime (so its local
// registrants receive nested contacts), or ctx is done. It returns
// immediately for a non-inside CCB. In production the master sequences
// startup on a readiness file; this is the in-process equivalent.
func (s *Server) WaitTunnelReady(ctx context.Context) error {
	if s.cfg.Upstream == nil {
		return nil
	}
	select {
	case <-s.tunnelReady:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
