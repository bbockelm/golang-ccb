package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"

	cedarserver "github.com/htcondor/cedar/server"

	"github.com/bbockelm/golang-ccb/transport/carrier"
)

// A job proxy's connection (docs/JOB_PROXY.md) reaches the exit as a job
// target that names its destination by host, as the job gave it, and port:
// vpn+name://HOST:PORT, an IPv6 address in brackets. The exit resolves the
// name itself and applies CCB_JOB_PROXY_TARGET_ALLOWLIST. An exit that
// predates the form refuses it, as it refuses every job target it cannot
// parse.
const jobTargetName = "vpn+name://"

func isJobProxyTarget(target string) bool { return strings.HasPrefix(target, jobTargetName) }

// jobProxyTarget is the target for host and port.
func jobProxyTarget(host string, port uint16) string {
	return jobTargetName + net.JoinHostPort(host, strconv.Itoa(int(port)))
}

// JobProxyTarget is one entry of Config.JobProxyTargetAllowlist: a host name,
// every name under a domain, or an address block, and a port or every port.
type JobProxyTarget struct {
	name     string       // lower case; for a domain, its suffix with the leading dot
	domain   bool         // name is a suffix
	prefix   netip.Prefix // valid for an address entry
	port     uint16
	anyPort  bool
	original string
}

func (t JobProxyTarget) String() string { return t.original }

func (t JobProxyTarget) portMatches(port uint16) bool { return t.anyPort || t.port == port }

// matchesName reports whether t is a name entry that covers host.
func (t JobProxyTarget) matchesName(host string) bool {
	switch {
	case t.prefix.IsValid():
		return false
	case t.domain:
		return strings.HasSuffix(host, t.name) && len(host) > len(t.name)
	}
	return host == t.name
}

// ParseJobProxyTargets parses CCB_JOB_PROXY_TARGET_ALLOWLIST: entries
// HOST:PORT separated by commas or spaces. HOST is a name, *.DOMAIN for every
// name under DOMAIN, an address or a CIDR block, an IPv6 one in brackets.
// PORT is a number or *.
func ParseJobProxyTargets(list string) ([]JobProxyTarget, error) {
	var out []JobProxyTarget
	for _, e := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		t, err := parseJobProxyTarget(e)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func parseJobProxyTarget(e string) (JobProxyTarget, error) {
	host, port, err := net.SplitHostPort(e)
	if err != nil || host == "" || port == "" {
		return JobProxyTarget{}, fmt.Errorf("%q is not HOST:PORT", e)
	}
	t := JobProxyTarget{original: e}
	if port == "*" {
		t.anyPort = true
	} else {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return JobProxyTarget{}, fmt.Errorf("%q: %q is not a port", e, port)
		}
		t.port = uint16(n)
	}
	switch {
	case strings.Contains(host, "/"):
		p, err := netip.ParsePrefix(host)
		if err != nil {
			return JobProxyTarget{}, fmt.Errorf("%q: %w", e, err)
		}
		t.prefix = p.Masked()
	case strings.HasPrefix(host, "*."):
		domain := strings.ToLower(strings.TrimSuffix(host[2:], "."))
		if !validName(domain) {
			return JobProxyTarget{}, fmt.Errorf("%q: %q is not a domain", e, host[2:])
		}
		t.name, t.domain = "."+domain, true
	default:
		if a, err := netip.ParseAddr(host); err == nil {
			if a.Zone() != "" {
				return JobProxyTarget{}, fmt.Errorf("%q: an address with a zone", e)
			}
			t.prefix = netip.PrefixFrom(a, a.BitLen())
			break
		}
		name := strings.ToLower(strings.TrimSuffix(host, "."))
		if !validName(name) {
			return JobProxyTarget{}, fmt.Errorf("%q: %q is not a host name", e, host)
		}
		t.name = name
	}
	// An IPv4 block written as IPv6 is judged as IPv4, as the addresses are.
	if a := t.prefix.Addr(); t.prefix.IsValid() && a.Is4In6() && t.prefix.Bits() >= 96 {
		t.prefix = netip.PrefixFrom(a.Unmap(), t.prefix.Bits()-96)
	}
	return t, nil
}

// validName reports whether s is a DNS host name: labels of letters, digits,
// hyphens and underscores, at most 253 bytes.
func validName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
			if !letter && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

// jobProxyPolicy decides where a job proxy's connections may go. Nothing is
// allowed that the allow-list does not name, and:
//
//   - the ports, addresses and deny-list of the job exit (jobExitPolicy.screen)
//     are refused whatever the list says;
//   - an address is reached by a name only through a name entry, and by an
//     address only through an address entry;
//   - an address entry lets a job reach an address that is not public only if
//     the entry lies in such a range, as CCB_VPN_TARGET_ALLOWLIST does; an
//     exact name entry names the host it allows, private or not; a name
//     covered only by *.DOMAIN entries reaches an address that is not public
//     only if an address entry allows it, or wildcardPrivate;
//   - one of the broker's own addresses is reached only through an address
//     entry that is exactly it, by a name or an address.
type jobProxyPolicy struct {
	allow []JobProxyTarget
	// all, with no allow-list, lets a job reach every destination the exit
	// screens through: every address but loopback, link-local, multicast and
	// cloud metadata ones, this broker's own, and those the deny-list and
	// blocked ports refuse.
	all  bool
	exit *jobExitPolicy
	// wildcardPrivate lets *.DOMAIN entries reach addresses that are not
	// public (Config.JobProxyWildcardPrivate).
	wildcardPrivate bool

	// lookup resolves a name; nil is the system resolver. For tests.
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// prefixesFor returns the address entries that cover port.
func (p *jobProxyPolicy) prefixesFor(port uint16) []netip.Prefix {
	var out []netip.Prefix
	for _, t := range p.allow {
		if t.prefix.IsValid() && t.portMatches(port) {
			out = append(out, t.prefix)
		}
	}
	return out
}

// reach is how a job names the destination it reaches.
type reach int

const (
	byAddress  reach = iota // an address, allowed by address entries
	byName                  // a name that an exact name entry covers
	byWildcard              // a name that only *.DOMAIN entries cover
	notNamed                // a name that no entry covers
)

// reachFor is how host, a name already lower-cased without its trailing
// dot, or an address, is reached on port.
func (p *jobProxyPolicy) reachFor(host string, port uint16) reach {
	if _, err := netip.ParseAddr(host); err == nil {
		return byAddress
	}
	if p.all {
		return byName
	}
	how := notNamed
	for _, t := range p.allow {
		if t.portMatches(port) && t.matchesName(host) {
			if !t.domain {
				return byName
			}
			how = byWildcard
		}
	}
	return how
}

// checkAddr applies the policy to an address a job reaches as how says.
func (p *jobProxyPolicy) checkAddr(ctx context.Context, dst netip.AddrPort, how reach) error {
	a, own, err := p.exit.screen(ctx, dst)
	if err != nil {
		return err
	}
	if p.all {
		if own {
			return fmt.Errorf("job traffic to %s refused: it is this broker's own address", a)
		}
		return nil
	}
	entries := p.prefixesFor(dst.Port())
	switch how {
	case byAddress:
		return allowedBy(a, own, entries, false, "CCB_JOB_PROXY_TARGET_ALLOWLIST")
	case notNamed:
		return fmt.Errorf("job traffic to %s refused by CCB_JOB_PROXY_TARGET_ALLOWLIST", a)
	case byWildcard:
		// Past a *.DOMAIN entry, an address that is not public needs
		// wildcardPrivate or an address entry of its own.
		if !p.wildcardPrivate && covers(notPublic, a) && allowedBy(a, own, entries, false, "") != nil {
			return fmt.Errorf("job traffic to %s refused: not a public address, which a *.DOMAIN entry does not reach (CCB_JOB_PROXY_WILDCARD_PRIVATE)", a)
		}
	}
	if !own {
		return nil
	}
	for _, e := range entries {
		if e.IsSingleIP() && e.Addr() == a {
			return nil
		}
	}
	return fmt.Errorf("job traffic to %s refused: it is this broker's own address", a)
}

// resolve returns the addresses a connection to host and port may be made to,
// in the order to try them, or why there are none.
func (p *jobProxyPolicy) resolve(ctx context.Context, host string, port uint16) ([]netip.AddrPort, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		dst := netip.AddrPortFrom(a, port)
		if err := p.checkAddr(ctx, dst, byAddress); err != nil {
			return nil, err
		}
		return []netip.AddrPort{dst}, nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if !validName(name) {
		return nil, fmt.Errorf("job traffic to %q refused: not a host name", host)
	}
	how := p.reachFor(name, port)
	if how == notNamed {
		return nil, fmt.Errorf("job traffic to %s refused by CCB_JOB_PROXY_TARGET_ALLOWLIST",
			net.JoinHostPort(name, strconv.Itoa(int(port))))
	}
	look := p.lookup
	if look == nil {
		look = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	// The absolute name: no search domain is tried.
	as, err := look(ctx, name+".")
	if err != nil {
		return nil, fmt.Errorf("resolving %s: %w", name, err)
	}
	var out []netip.AddrPort
	var first error
	for _, a := range as {
		dst := netip.AddrPortFrom(a.Unmap(), port)
		if err := p.checkAddr(ctx, dst, how); err != nil {
			first = cmpErr(first, err)
			continue
		}
		out = append(out, dst)
	}
	if len(out) == 0 {
		if first == nil {
			first = fmt.Errorf("%s has no address", name)
		}
		return nil, fmt.Errorf("job traffic to %s refused: %w", name, first)
	}
	return out, nil
}

func cmpErr(first, err error) error {
	if first != nil {
		return first
	}
	return err
}

// connectJobProxyTarget reaches the destination of a job proxy's connection.
func (s *Server) connectJobProxyTarget(ctx context.Context, target string) (net.Conn, error) {
	p := s.jobProxyExit
	if p == nil {
		return nil, targetRefused{errors.New("this broker does not carry job proxy traffic (CCB_JOB_PROXY_EXIT)")}
	}
	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(target, jobTargetName))
	port, perr := strconv.ParseUint(portStr, 10, 16)
	if err != nil || perr != nil || port == 0 || host == "" {
		return nil, targetRefused{fmt.Errorf("bad job target %q", target)}
	}
	dctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
	defer cancel()
	dsts, err := p.resolve(dctx, host, uint16(port))
	if err != nil {
		return nil, targetRefused{err}
	}
	how := p.reachFor(strings.ToLower(strings.TrimSuffix(host, ".")), uint16(port))
	control := func(_, address string, _ syscall.RawConn) error {
		dst, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("bad dial address %q: %w", address, err)
		}
		return p.checkAddr(dctx, dst, how)
	}
	d := net.Dialer{Control: chainDialControl(control, s.cfg.DialControl)}
	var last error
	for _, dst := range dsts {
		conn, err := d.DialContext(dctx, "tcp", dst.String())
		if err == nil {
			return conn, nil
		}
		last = err
		if dctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("failed to dial target: %w", last)
}

// jobProxyPipes counts the job proxy connections each pipe, or each peer not
// on a pipe, has open at the exit (Config.JobProxyMaxStreamsPerPipe).
type jobProxyPipes struct {
	mu sync.Mutex
	n  map[string]int
}

// pipeKey names the pipe c arrived on, or its peer when it did not arrive on
// one.
func pipeKey(c *cedarserver.Conn) string {
	if id, ok := carrier.PipeIDOf(c.Stream.GetConnection()); ok {
		return "pipe " + strconv.FormatUint(id, 10)
	}
	host := c.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return "peer " + c.AuthorizationUser() + " at " + host
}

// take counts a connection against key, or refuses it at max.
func (p *jobProxyPipes) take(key string, max int) (release func(), err error) {
	if max <= 0 {
		return func() {}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n == nil {
		p.n = map[string]int{}
	}
	if p.n[key] >= max {
		return nil, &LimitError{What: "job proxy connections", Scope: "per-pipe", Source: key,
			Limit: fmt.Sprintf("%d at once", max), AtCap: true}
	}
	p.n[key]++
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.n[key]--; p.n[key] <= 0 {
				delete(p.n, key)
			}
		})
	}, nil
}

// jobNameKey carries, in a context, the name a job's connection goes to the
// next hop under.
type jobNameKey struct{}

func withJobName(ctx context.Context, name string) context.Context {
	if name == "" {
		return ctx
	}
	return context.WithValue(ctx, jobNameKey{}, name)
}

func jobNameFrom(ctx context.Context) string {
	n, _ := ctx.Value(jobNameKey{}).(string)
	return n
}
