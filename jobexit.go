package ccbserver

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/htcondor/cedar/addresses"
	cedarserver "github.com/htcondor/cedar/server"

	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// Job traffic at the exit.
//
// A broker that gives jobs a network (jobnet.go) sends each of their flows to
// its next hop as a CCB_PROXY_CONNECT whose target is not a Sinful but one of
// the forms below. The brokers on the way pass a target on as it is. The one
// that dials tells job traffic from a daemon's by it, and applies the policy
// here in place of the outbound proxy's. One that predates these forms cannot
// parse them and refuses the request, so it never dials a job's flow under the
// daemons' allow-list.
const (
	jobTargetPrefix = "vpn+"
	jobTargetTCP    = "vpn+tcp://"
	jobTargetUDP    = "vpn+udp://"
	// jobTargetCheck asks whether the exit carries job traffic: it answers
	// with a JobExit, as JSON, and closes.
	jobTargetCheck = "vpn+check"
)

func isJobTarget(target string) bool { return strings.HasPrefix(target, jobTargetPrefix) }

// jobTarget is the target for a flow to dst; network is "tcp" or "udp".
func jobTarget(network string, dst netip.AddrPort) string {
	return jobTargetPrefix + network + "://" + dst.String()
}

// JobExit is what an exit says it does for jobs.
type JobExit struct {
	// UDP reports that it relays UDP as well as TCP.
	UDP bool `json:"udp"`
}

// connectJobTarget reaches the target of a job's flow.
func (s *Server) connectJobTarget(ctx context.Context, target string) (net.Conn, error) {
	if isJobProxyTarget(target) {
		return s.connectJobProxyTarget(ctx, target)
	}
	if !s.cfg.VPNExit {
		return nil, targetRefused{fmt.Errorf("this broker does not carry job traffic (CCB_VPN_EXIT)")}
	}
	if target == jobTargetCheck {
		return jobExitAnswer(JobExit{UDP: true})
	}
	network, addr := "tcp", ""
	if a, ok := strings.CutPrefix(target, jobTargetTCP); ok {
		addr = a
	} else if a, ok := strings.CutPrefix(target, jobTargetUDP); ok {
		network, addr = "udp", a
	}
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, targetRefused{fmt.Errorf("bad job target %q", target)}
	}
	if err := s.jobExit.check(ctx, dst); err != nil {
		return nil, targetRefused{atJobDst(dst, err)}
	}
	dctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
	defer cancel()
	d := net.Dialer{Control: chainDialControl(s.jobExit.dialControl(dctx), s.cfg.DialControl)}
	conn, err := d.DialContext(dctx, network, dst.String())
	if err != nil {
		return nil, fmt.Errorf("failed to dial target: %w", atJobDst(dst, err))
	}
	if network == "udp" {
		return vpnwire.NewDatagramStream(conn), nil
	}
	return conn, nil
}

// jobExitAnswer is a connection that says x and ends.
func jobExitAnswer(x JobExit) (net.Conn, error) {
	msg, err := json.Marshal(x)
	if err != nil {
		return nil, err
	}
	near, far := net.Pipe()
	go func() {
		defer func() { _ = far.Close() }()
		_ = far.SetDeadline(time.Now().Add(jobExitAnswerTimeout))
		_, _ = far.Write(msg)
	}()
	return near, nil
}

// passJobExitAnswer gives the peer what the exit, whose answer conn is, says it
// does for jobs. The broker is done with the peer then, read or not.
func (s *Server) passJobExitAnswer(ctx context.Context, c *cedarserver.Conn, conn net.Conn, rt *requestTrace) error {
	_ = conn.SetReadDeadline(time.Now().Add(jobExitAnswerTimeout))
	msg, err := io.ReadAll(io.LimitReader(conn, maxJobExitAnswer))
	_ = conn.Close()
	if err != nil {
		rt.end(TraceUnreachable)
		return s.replyFailure(ctx, c, "reading the exit's answer: "+err.Error())
	}
	if err := s.replySuccess(ctx, c, false); err != nil {
		return err
	}
	rt.end(TraceOK)
	peer := c.Stream.GetConnection()
	_ = peer.SetWriteDeadline(time.Now().Add(jobExitAnswerTimeout))
	_, err = peer.Write(msg)
	return err
}

// The longest JobExit a broker reads, and how long it and its peer have for it.
const (
	maxJobExitAnswer     = 4 << 10
	jobExitAnswerTimeout = 5 * time.Second
)

// DefaultVPNBlockedPorts are the ports jobs may not connect to by default:
// mail servers take mail from strangers on 25, and judge whoever sends it by
// the address it comes from, which is the exit's.
var DefaultVPNBlockedPorts = []uint16{25}

// jobExitPolicy decides where jobs may connect: to no port in blocked and no
// address in deny, and to the addresses of the allow-list. The zero allow-list
// is every public address. With entries, it is the addresses they cover, and:
//
//   - the addresses daemons' connections are refused (isLocalIP), multicast,
//     broadcast and the rest of neverForJobs are refused whatever the list says;
//   - an address that is not public (private, carrier-grade NAT, and the
//     other ranges set aside for special uses) is allowed only by an entry
//     that itself lies in such a range, so 0.0.0.0/0 and ::/0 mean the
//     Internet;
//   - one of the broker's own addresses is allowed only by an entry that
//     names exactly it.
//
// An IPv6 address that stands for an IPv4 one is judged as that (asIPv4), or
// is in neverForJobs.
type jobExitPolicy struct {
	allow   []netip.Prefix
	deny    []netip.Prefix
	blocked []uint16
	public  string // the broker's public address, a host:port or a sinful

	mu   sync.Mutex
	own  map[netip.Addr]bool
	err  error     // why own is not known
	next time.Time // when to read it again

	// named are the addresses of the name in public, if it is one, which are
	// looked up apart from the checks: a check waits for the lookup only
	// while none has succeeded. namedDone is closed when the lookup under way
	// ends, and nil when none is.
	named      []netip.Addr
	namedErr   error
	namedNext  time.Time
	namedDone  chan struct{}
	namedKnown bool

	// For tests: how the broker's own addresses are read, how often, and how
	// a name is looked up.
	ownAddresses func(ctx context.Context, public string) (map[netip.Addr]bool, error)
	ownEvery     time.Duration
	lookup       func(ctx context.Context, host string) ([]netip.Addr, error)
}

// The broker's own addresses are read again this often, and this soon after a
// failure to read them.
const (
	jobOwnAddressesEvery = 30 * time.Second
	jobOwnAddressesRetry = 5 * time.Second
)

// neverForJobs are refused whatever the allow-list says, as are the addresses
// isLocalIP and Addr.IsMulticast report, and IPv6 ones that are neither global
// unicast addresses (globalIPv6) nor in notPublic.
var neverForJobs = prefixes("0.0.0.0/8", "240.0.0.0/4",
	"2001::/32", "2002::/16", // Teredo and 6to4, which carry IPv4 addresses
	// Clouds' metadata services that have no link-local address.
	"100.100.100.200/32", "168.63.129.16/32", "192.0.0.192/32", "fd00:ec2::/32", "fd20:ce::254/128")

var globalIPv6 = netip.MustParsePrefix("2000::/3")

// notPublic are the ranges that are not part of the public Internet and are
// not refused outright.
var notPublic = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", // private
	"100.64.0.0/10",                                                // carrier-grade NAT
	"192.0.0.0/24", "192.88.99.0/24", "198.18.0.0/15", "2001::/23", // protocol assignments, 6to4 relays, benchmarks
	"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20") // documentation

// nat64 is the prefix under which a network's translator puts every IPv4
// address. The one for a site's own use, 64:ff9b:1::/48, is refused like the
// rest of what is not global: where in it the IPv4 address is varies.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// asIPv4 returns the IPv4 address that connecting to a reaches, if a stands for
// one, and otherwise a.
func asIPv4(a netip.Addr) netip.Addr {
	if nat64.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return a.Unmap()
}

func prefixes(ss ...string) []netip.Prefix {
	ps := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		ps[i] = netip.MustParsePrefix(s)
	}
	return ps
}

func covers(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (p *jobExitPolicy) check(ctx context.Context, dst netip.AddrPort) error {
	a, own, err := p.screen(ctx, dst)
	if err != nil {
		return err
	}
	return allowedBy(a, own, p.allow, len(p.allow) == 0, "CCB_VPN_TARGET_ALLOWLIST")
}

// screen refuses what no list can allow: the blocked ports, the addresses
// no job may reach and those of the deny-list. It returns the address as it
// is judged (asIPv4), and whether it is one of the broker's own.
func (p *jobExitPolicy) screen(ctx context.Context, dst netip.AddrPort) (netip.Addr, bool, error) {
	named := dst.Addr().Unmap()
	a := asIPv4(named)
	if slices.Contains(p.blocked, dst.Port()) {
		return a, false, fmt.Errorf("job traffic to port %d refused by CCB_VPN_BLOCKED_PORTS", dst.Port())
	}
	// A zone names one of this host's links, and no prefix contains an
	// address with one.
	if a.Zone() != "" || isLocalIP(a.AsSlice()) || a.IsMulticast() || covers(neverForJobs, a) ||
		a.Is6() && !globalIPv6.Contains(a) && !covers(notPublic, a) {
		return a, false, fmt.Errorf("job traffic to %s refused: not an address jobs may reach", named)
	}
	if covers(p.deny, a) || covers(p.deny, named) {
		return a, false, fmt.Errorf("job traffic to %s refused by CCB_VPN_TARGET_DENYLIST", named)
	}
	own, err := p.isOwn(ctx, a)
	if err != nil {
		return a, false, fmt.Errorf("job traffic to %s refused: this broker's own addresses are not known: %w", a, err)
	}
	return a, own, nil
}

// allowedBy reports whether allow lets a job reach a, which screen passed:
// an address that is not public only by an entry that itself lies in
// notPublic, and one of the broker's own addresses only by an entry that is
// exactly it. With open, an empty allow lets every public address through.
// knob names allow in the refusal.
func allowedBy(a netip.Addr, own bool, allow []netip.Prefix, open bool, knob string) error {
	special := covers(notPublic, a)
	if open && !special && !own {
		return nil
	}
	for _, e := range allow {
		switch {
		case !e.Contains(a):
		case own && !e.IsSingleIP():
		case special && !within(notPublic, e):
		default:
			return nil
		}
	}
	switch {
	case own:
		return fmt.Errorf("job traffic to %s refused: it is this broker's own address", a)
	case special:
		return fmt.Errorf("job traffic to %s refused: not a public address", a)
	}
	return fmt.Errorf("job traffic to %s refused by %s", a, knob)
}

// dialControl is check for a net.Dialer, on the address a socket is about to
// connect to.
func (p *jobExitPolicy) dialControl(ctx context.Context) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		dst, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("bad dial address %q: %w", address, err)
		}
		return p.check(ctx, dst)
	}
}

// within reports whether one of ps contains all of e.
func within(ps []netip.Prefix, e netip.Prefix) bool {
	for _, p := range ps {
		if e.Bits() >= p.Bits() && p.Contains(e.Addr()) {
			return true
		}
	}
	return false
}

// isOwn reports whether a is an address of this broker's.
func (p *jobExitPolicy) isOwn(ctx context.Context, a netip.Addr) (bool, error) {
	if host := publicName(p.public); host != "" {
		named, err := p.namedAddresses(ctx, host)
		if err != nil {
			return false, err
		}
		if slices.Contains(named, a) {
			return true, nil
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := time.Now(); !now.Before(p.next) {
		find := p.ownAddresses
		if find == nil {
			find = ownAddresses
		}
		own, err := find(ctx, p.public)
		if err == nil {
			p.own, p.err, p.next = own, nil, now.Add(cmp.Or(p.ownEvery, jobOwnAddressesEvery))
		} else {
			// Those known before, if any, still stand.
			p.err, p.next = err, now.Add(jobOwnAddressesRetry)
		}
	}
	if p.own == nil {
		return false, p.err
	}
	return p.own[a], nil
}

// namedAddresses returns the addresses of host, the name in the broker's
// public address, as last looked up. It starts a lookup when one is due, and
// waits for it only while no lookup has succeeded.
func (p *jobExitPolicy) namedAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	p.mu.Lock()
	if p.namedDone == nil && !time.Now().Before(p.namedNext) {
		done := make(chan struct{})
		p.namedDone = done
		go p.lookUpNamed(host, done)
	}
	done := p.namedDone
	if !p.namedKnown && done != nil {
		p.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		p.mu.Lock()
	}
	defer p.mu.Unlock()
	if !p.namedKnown {
		return nil, p.namedErr
	}
	return p.named, nil
}

func (p *jobExitPolicy) lookUpNamed(host string, done chan struct{}) {
	defer close(done)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	look := p.lookup
	if look == nil {
		look = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	as, err := look(ctx, host)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.namedDone = nil
	if err != nil {
		// Those known before, if any, still stand.
		p.namedErr, p.namedNext = err, time.Now().Add(jobOwnAddressesRetry)
		return
	}
	named := make([]netip.Addr, 0, len(as))
	for _, a := range as {
		named = append(named, a.Unmap())
	}
	p.named = named
	p.namedKnown, p.namedErr = true, nil
	p.namedNext = time.Now().Add(cmp.Or(p.ownEvery, jobOwnAddressesEvery))
}

// publicName is the host in public if it is a name, not an address.
func publicName(public string) string {
	info, err := addresses.ParseSinful(public)
	if err != nil || info.Host == "" {
		return ""
	}
	if _, err := netip.ParseAddr(strings.Trim(info.Host, "[]")); err == nil {
		return ""
	}
	return info.Host
}

// ownAddresses returns the addresses of this host's interfaces, and the one in
// public if it is an address, which behind a NAT or a load balancer is none of
// them. A name in public is looked up apart.
func ownAddresses(_ context.Context, public string) (map[netip.Addr]bool, error) {
	own := map[netip.Addr]bool{}
	ifs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, i := range ifs {
		if p, err := netip.ParsePrefix(i.String()); err == nil {
			own[p.Addr().Unmap()] = true
		}
	}
	info, err := addresses.ParseSinful(public)
	if err != nil || info.Host == "" {
		return own, nil
	}
	if a, err := netip.ParseAddr(strings.Trim(info.Host, "[]")); err == nil {
		own[a.Unmap()] = true
	}
	return own, nil
}

// ParseJobNetworks parses a list for Config.VPNTargetAllowlist or
// VPNTargetDenylist: addresses and CIDR blocks of either family. Jobs' names
// are resolved before their flows reach the exit, so a name cannot be an entry.
func ParseJobNetworks(list string) ([]netip.Prefix, error) { return parseNetworks(list) }

// ParseJobPorts parses the entries of Config.VPNBlockedPorts: port numbers, or
// the one word "none".
func ParseJobPorts(entries []string) ([]uint16, error) {
	if len(entries) == 1 && strings.EqualFold(entries[0], "none") {
		return []uint16{}, nil
	}
	if len(entries) == 0 {
		return nil, errors.New(`no port is named; "none" blocks no port`)
	}
	out := make([]uint16, 0, len(entries))
	for _, e := range entries {
		n, err := strconv.ParseUint(e, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("%q is not a port", e)
		}
		out = append(out, uint16(n))
	}
	return out, nil
}

// jobDstError is a job flow's failure at one address of its destination: the
// one refused, or the last one dialed. The address is as the policy judges
// it (asIPv4).
type jobDstError struct {
	addr netip.Addr
	err  error
}

func (e *jobDstError) Error() string { return e.err.Error() }
func (e *jobDstError) Unwrap() error { return e.err }

// atJobDst returns err as a failure at dst.
func atJobDst(dst netip.AddrPort, err error) error {
	return &jobDstError{addr: asIPv4(dst.Addr()), err: err}
}
