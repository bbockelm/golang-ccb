package ccbserver

import (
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
		return nil, targetRefused{err}
	}
	dctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
	defer cancel()
	// The policy again, on the address the socket is about to connect to.
	control := func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("bad dial address %q: %w", address, err)
		}
		return s.jobExit.check(dctx, ap)
	}
	d := net.Dialer{Control: chainDialControl(control, s.cfg.DialControl)}
	conn, err := d.DialContext(dctx, network, dst.String())
	if err != nil {
		return nil, fmt.Errorf("failed to dial target: %w", err)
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
		_ = far.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = far.Write(msg)
		_, _ = io.Copy(io.Discard, far)
	}()
	return near, nil
}

// DefaultVPNBlockedPorts are the ports jobs may not connect to by default:
// mail servers take mail from strangers on 25, and judge whoever sends it by
// the address it comes from, which is the exit's.
var DefaultVPNBlockedPorts = []uint16{25}

// jobExitPolicy decides where jobs may connect: to no port in blocked, at any
// address, and to the addresses of the allow-list. The zero allow-list is every
// public address. With entries, it is the addresses they cover, and:
//
//   - loopback, link-local, multicast, broadcast and unspecified addresses
//     are refused whatever the list says;
//   - an address that is not public (private, carrier-grade NAT, and the
//     other ranges set aside for special uses) is allowed only by an entry
//     that itself lies in such a range, so 0.0.0.0/0 means the Internet;
//   - one of the broker's own addresses is allowed only by an entry that
//     names exactly it.
//
// The network a job sees is IPv4, so nothing else is allowed.
type jobExitPolicy struct {
	allow   []netip.Prefix
	blocked []uint16
	public  string // the broker's public address, a host:port or a sinful

	mu   sync.Mutex
	own  map[netip.Addr]bool
	err  error     // why own is not known
	next time.Time // when to read it again

	ownAddresses func(ctx context.Context, public string) (map[netip.Addr]bool, error) // for tests
}

// The broker's own addresses are read again this often, and this soon after a
// failure to read them.
const (
	jobOwnAddressesEvery = 30 * time.Second
	jobOwnAddressesRetry = 5 * time.Second
)

// neverForJobs are refused whatever the allow-list says.
var neverForJobs = prefixes("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4")

// notPublic are the IPv4 ranges that are not part of the public Internet and
// are not in neverForJobs.
var notPublic = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", // private
	"100.64.0.0/10",                                   // carrier-grade NAT
	"192.0.0.0/24", "192.88.99.0/24", "198.18.0.0/15", // protocol assignments, 6to4 relays, benchmarks
	"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24") // documentation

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
	a := dst.Addr().Unmap()
	if slices.Contains(p.blocked, dst.Port()) {
		return fmt.Errorf("job traffic to port %d refused by CCB_VPN_BLOCKED_PORTS", dst.Port())
	}
	if !a.Is4() {
		return fmt.Errorf("job traffic to %s refused: only IPv4 is carried", a)
	}
	if covers(neverForJobs, a) {
		return fmt.Errorf("job traffic to %s refused: not an address jobs may reach", a)
	}
	own, err := p.isOwn(ctx, a)
	if err != nil {
		return fmt.Errorf("job traffic to %s refused: this broker's own addresses are not known: %w", a, err)
	}
	special := covers(notPublic, a)
	if len(p.allow) == 0 && !special && !own {
		return nil
	}
	for _, e := range p.allow {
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
	return fmt.Errorf("job traffic to %s refused by CCB_VPN_TARGET_ALLOWLIST", a)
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
	p.mu.Lock()
	defer p.mu.Unlock()
	if now := time.Now(); !now.Before(p.next) {
		find := p.ownAddresses
		if find == nil {
			find = ownAddresses
		}
		own, err := find(ctx, p.public)
		if err == nil {
			p.own, p.err, p.next = own, nil, now.Add(jobOwnAddressesEvery)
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

// ownAddresses returns the addresses of this host's interfaces, and of the
// host in public, which behind a NAT or a load balancer is none of them.
func ownAddresses(ctx context.Context, public string) (map[netip.Addr]bool, error) {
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
	if a, err := netip.ParseAddr(info.Host); err == nil {
		own[a.Unmap()] = true
		return own, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	as, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", info.Host)
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		own[a.Unmap()] = true
	}
	return own, nil
}

// ParseJobAllowlist parses the entries of Config.VPNTargetAllowlist: IPv4
// addresses and CIDR blocks. Jobs' names are resolved before their flows
// reach the exit, so a name cannot be an entry.
func ParseJobAllowlist(entries []string) ([]netip.Prefix, error) {
	if len(entries) == 0 {
		return nil, errors.New("no address is named")
	}
	var out []netip.Prefix
	for _, e := range entries {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			a, aerr := netip.ParseAddr(e)
			if aerr != nil {
				return nil, fmt.Errorf("%q is not an IPv4 address or CIDR block", e)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("%q is not an IPv4 address or CIDR block", e)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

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
