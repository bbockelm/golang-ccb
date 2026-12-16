package ccbserver

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// Jobs' flows can fill their share of the broker's relays and no more, in the
// broker and in each class, and what the pool's own connections hold does not
// count against theirs, but for the total.
func TestJobsCountedApart(t *testing.T) {
	lm := testLimiter(t, Limits{
		Default: ClassLimits{MaxSplices: 2, MaxSplicesClass: 3},
		Total:   TotalLimits{MaxSplices: 8},
		Classes: []NetworkClass{{Name: "OTHER", Networks: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}},
	})
	daemon := endpoint{noSource: true}
	job := daemon.forJob()
	hold := func(what string, ep endpoint, ok bool) func() {
		t.Helper()
		release, err := lm.acquire(kindSplices, ep)
		if (err == nil) != ok {
			t.Fatalf("%s: %v", what, err)
		}
		return release
	}
	for range 3 {
		hold("a job within the class's cap", job, true)
	}
	hold("a fourth, over the class's cap", job, false)
	hold("a daemon of the class the jobs filled", daemon, true)

	other := ep("198.51.100.1")
	release := hold("a job to another class", other.forJob(), true)
	_, err := lm.acquire(kindSplices, other.forJob())
	if e := new(LimitError); !errors.As(err, &e) || !e.AtCap || e.Scope != scopeJobs.String() {
		t.Errorf("a fifth job, over half of the broker's relays: %v", err)
	}
	for range 3 {
		hold("the pool's own connections, up to the total", other, true)
	}
	release()
	hold("the last relay", other, true)
	hold("a job, with the broker full", other.forJob(), false)
}

func TestJobsShareOfRates(t *testing.T) {
	lm := testLimiter(t, Limits{
		Default: ClassLimits{ProxyConnectClass: Rate{PerSecond: 0.001, Burst: 2}},
		Total:   TotalLimits{ProxyConnect: Rate{PerSecond: 0.001, Burst: 6}, JobFlow: Rate{PerSecond: 100}},
		Classes: []NetworkClass{{Name: "OTHER", Networks: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}},
	})
	daemon, other := endpoint{noSource: true}, ep("198.51.100.1")
	take := func(ep endpoint) error { return lm.take(t.Context(), kindProxyConnect, 0, ep) }
	for range 2 {
		if err := take(daemon.forJob()); err != nil {
			t.Fatal(err)
		}
	}
	if take(daemon.forJob()) == nil {
		t.Error("a job over its class's burst")
	}
	if err := take(daemon); err != nil {
		t.Errorf("a daemon of the class the jobs used up: %v", err)
	}
	if err := take(other.forJob()); err != nil {
		t.Errorf("a job of another class: %v", err)
	}
	if take(other.forJob()) == nil {
		t.Error("a job over half of the broker's burst")
	}
	if err := take(other); err != nil {
		t.Errorf("a daemon, with the jobs' half used up: %v", err)
	}
}

// Jobs' bytes are under the broker's limit like any others, and under their own
// exactly as it is set.
func TestJobBandwidth(t *testing.T) {
	const whole, jobs = 100 << 20, 90 << 20
	for _, tc := range []struct {
		name        string
		total, own  float64
		daemon, job []float64
	}{
		{"neither", 0, 0, nil, nil},
		{"the broker's", whole, 0, []float64{whole}, []float64{whole}},
		{"the jobs'", 0, jobs, nil, []float64{jobs}},
		{"both", whole, jobs, []float64{whole}, []float64{jobs, whole}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lm := testLimiter(t, Limits{Total: TotalLimits{Bandwidth: Rate{PerSecond: tc.total}, JobBandwidth: Rate{PerSecond: tc.own}}})
			rates := func(ep endpoint) (out []float64) {
				for _, l := range lm.bandwidthFor(ep) {
					out = append(out, float64(l.Limit()))
				}
				return out
			}
			daemon := ep("198.51.100.1")
			if got := rates(daemon); !slices.Equal(got, tc.daemon) {
				t.Errorf("a daemon's relay is held to %v, want %v", got, tc.daemon)
			}
			if got := rates(daemon.forJob()); !slices.Equal(got, tc.job) {
				t.Errorf("a job's flow is held to %v, want %v", got, tc.job)
			}
		})
	}
}

// An endpoint no limit applies to, as a broker on the same host, sends jobs'
// flows that they do apply to.
func TestJobsNeverExempt(t *testing.T) {
	lm := testLimiter(t, Limits{Total: TotalLimits{MaxJobFlows: 1}})
	job := endpoint{addr: netip.MustParseAddr("127.0.0.1"), exempt: true}.forJob()
	if _, err := lm.acquire(kindSplices, job); err != nil {
		t.Fatal(err)
	}
	if _, err := lm.acquire(kindSplices, job); err == nil {
		t.Error("a second flow admitted over MaxJobFlows = 1")
	}
}

func TestJobLimits(t *testing.T) {
	rate := func(perSecond float64, burst int) Rate { return Rate{PerSecond: perSecond, Burst: burst} }
	for _, tc := range []struct {
		name      string
		knobs     map[string]string
		flow, bw  Rate
		flowsHeld int
	}{
		{"default", nil, DefaultJobFlow, Rate{}, DefaultMaxJobFlows},
		{"set", map[string]string{"CCB_LIMIT_JOB_FLOW_TOTAL_RATE": "10", "CCB_LIMIT_JOB_FLOW_TOTAL_BURST": "20",
			"CCB_LIMIT_JOB_BANDWIDTH_TOTAL_RATE": "100M", "CCB_LIMIT_MAX_JOB_FLOWS_TOTAL": "9"},
			rate(10, 20), rate(100<<20, 0), 9},
		{"none", map[string]string{"CCB_LIMIT_JOB_FLOW_TOTAL_RATE": "0", "CCB_LIMIT_MAX_JOB_FLOWS_TOTAL": "0"},
			Rate{}, Rate{}, 0},
		{"half of the whole", map[string]string{"CCB_LIMIT_JOB_FLOW_TOTAL_RATE": "0", "CCB_LIMIT_MAX_JOB_FLOWS_TOTAL": "900",
			"CCB_LIMIT_PROXY_CONNECT_TOTAL_RATE": "30", "CCB_LIMIT_PROXY_CONNECT_TOTAL_BURST": "50",
			"CCB_LIMIT_MAX_SPLICES_TOTAL": "1000"},
			rate(15, 25), Rate{}, 500},
		{"burst over half of the whole", map[string]string{"CCB_LIMIT_PROXY_CONNECT_TOTAL_RATE": "2000"},
			rate(500, 1000), Rate{}, DefaultMaxJobFlows},
		{"bandwidth, of the broker only", map[string]string{"CCB_LIMIT_BANDWIDTH_TOTAL_RATE": "100M"},
			DefaultJobFlow, Rate{}, DefaultMaxJobFlows},
		{"bandwidth, over half of the broker's", map[string]string{"CCB_LIMIT_BANDWIDTH_TOTAL_RATE": "100M",
			"CCB_LIMIT_JOB_BANDWIDTH_TOTAL_RATE": "90M", "CCB_LIMIT_JOB_BANDWIDTH_TOTAL_BURST": "200M"},
			DefaultJobFlow, rate(90<<20, 200<<20), DefaultMaxJobFlows},
		{"bandwidth, under half of the broker's", map[string]string{"CCB_LIMIT_BANDWIDTH_TOTAL_RATE": "100M",
			"CCB_LIMIT_JOB_BANDWIDTH_TOTAL_RATE": "1M"},
			DefaultJobFlow, rate(1<<20, 0), DefaultMaxJobFlows},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := LimitsFromConfig(func(k string) (string, bool) { v, ok := tc.knobs[k]; return v, ok })
			if err != nil {
				t.Fatal(err)
			}
			if got := jobRate(&l.Total, kindProxyConnect); got != tc.flow {
				t.Errorf("flows opened: %+v, want %+v", got, tc.flow)
			}
			if got := jobRate(&l.Total, kindBandwidth); got != tc.bw {
				t.Errorf("bandwidth: %+v, want %+v", got, tc.bw)
			}
			if got := jobCap(&l.Total, kindSplices); got != tc.flowsHeld {
				t.Errorf("flows at once: %d, want %d", got, tc.flowsHeld)
			}
			if got, want := identityCap(&l.Total, kindSplices), tc.flowsHeld/4; got != want {
				t.Errorf("flows at once of one identity: %d, want %d", got, want)
			}
			if got, want := identityRate(&l.Total, kindProxyConnect).PerSecond, tc.flow.PerSecond/4; got != want {
				t.Errorf("flows opened by one identity: %g/s, want %g", got, want)
			}
		})
	}
}

// pipeOutbound is an exit's way out with no sockets in it: every destination
// echoes what it is sent.
type pipeOutbound struct {
	srv   *Server
	dials atomic.Int32
}

func (p *pipeOutbound) describe() string { return "in memory" }

func (p *pipeOutbound) connect(ctx context.Context, target string, _ int) (net.Conn, error) {
	if target == jobTargetCheck {
		return p.srv.connectJobTarget(ctx, target)
	}
	p.dials.Add(1)
	near, far := net.Pipe()
	go func() { _, _ = io.Copy(far, far); _ = far.Close() }()
	return hangsUp{near}, nil
}

// hangsUp is a connection that ends once this side has no more to send. A pipe
// alone has no way to say that, and a relay would wait out its drain grace.
type hangsUp struct{ net.Conn }

func (c hangsUp) CloseWrite() error { return c.Close() }

// bubbleJobBrokers is the broker on the jobs' host and the exit that is its
// next hop, in a bubble.
func bubbleJobBrokers(t *testing.T, atHost, atExit Limits) (local, exit *bubbleBroker, out *pipeOutbound) {
	t.Helper()
	exit = newBubbleBroker(t, atExit, func(c *Config) { c.OutboundProxy, c.VPNExit, c.VPNAuthorizer = true, true, anySender })
	out = &pipeOutbound{srv: exit.srv}
	exit.srv.outbound = out
	local = newBubbleBroker(t, atHost, func(c *Config) {
		c.PublicAddress = "192.0.2.101:9618"
		c.OutboundNextHop = "<192.0.2.100:9618>"
		c.OutboundNextHopSecurity = plaintextSec()
	})
	local.srv.outbound.(*nextHopTransport).dial = func(context.Context, string) (net.Conn, error) {
		return hangsUp{exit.dial("198.51.100.1")}, nil
	}
	return local, exit, out
}

// openFlow opens a job's flow and reports what the job sees: the connection, or
// why there is none.
func openFlow(t *testing.T, b *bubbleBroker) (net.Conn, error) {
	t.Helper()
	near, far := net.Pipe()
	opened, ended := make(chan struct{}), make(chan error, 1)
	go func() {
		ended <- b.srv.JobNetwork().Relay(t.Context(), JobFlow{Network: "tcp", Dst: netip.MustParseAddrPort("93.184.216.34:80")},
			func() (net.Conn, error) { close(opened); return far, nil })
	}()
	select {
	case <-opened:
		return near, nil
	case err := <-ended:
		return nil, err
	}
}

func wantEcho(t *testing.T, who string, c net.Conn) {
	t.Helper()
	got := make([]byte, 5)
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Errorf("%s: %v", who, err)
	} else if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello" {
		t.Errorf("%s: read %q, %v", who, got, err)
	}
}

// With the jobs' share of the exit used up, the next job's flow is refused and
// counted, and a daemon's connection through the same exit still works.
func TestJobsDoNotStarveDaemons(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, exit, _ := bubbleJobBrokers(t, Limits{}, Limits{Total: TotalLimits{MaxSplices: 2}})
		job, err := openFlow(t, local)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openFlow(t, local); err == nil || !strings.Contains(err.Error(), "jobs' limit of 1 at once") {
			t.Errorf("a second flow: %v", err)
		}
		synctest.Wait()
		if n := stat(t, exit.srv, "CCBVPNFlowsFailed"); n != 1 {
			t.Errorf("%d flows counted as failed, want the one refused", n)
		}
		// Asking whether the exit carries jobs is their share to use, too.
		if _, err := local.srv.JobNetwork().Check(t.Context()); err == nil || !strings.Contains(err.Error(), "jobs' limit of 1 at once") {
			t.Errorf("Check, with the jobs' share used up: %v", err)
		}

		daemon, err := ccb.OutboundConnect(t.Context(), "192.0.2.100:9618", "<93.184.216.35:9618>",
			ccb.OutboundOptions{Security: plaintextSec(), Dial: exit.dialer("198.51.100.1")})
		if err != nil {
			t.Fatalf("a daemon's connection: %v", err)
		}
		wantEcho(t, "the daemon", daemon)
		wantEcho(t, "the job", job)

		_ = job.Close()
		synctest.Wait()
		if job, err = openFlow(t, local); err != nil {
			t.Fatalf("a flow after the first ended: %v", err)
		}
		_, _ = job.Close(), daemon.Close()
	})
}

// Both brokers hold jobs to their rate, the exit before it dials.
func TestJobFlowRate(t *testing.T) {
	const every = 10 * time.Second
	lim := Limits{Total: TotalLimits{JobFlow: Rate{PerSecond: 1 / every.Seconds(), Burst: 1}}}
	for name, at := range map[string]struct{ host, exit Limits }{
		"the jobs' host": {host: lim}, "the exit": {exit: lim},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, _, out := bubbleJobBrokers(t, at.host, at.exit)
				for i := range int32(2) {
					c, err := openFlow(t, local)
					if err != nil {
						t.Fatalf("flow %d: %v", i, err)
					}
					_ = c.Close()
					if _, err := openFlow(t, local); err == nil || !strings.Contains(err.Error(), "jobs' limit") {
						t.Errorf("a flow over the rate: %v", err)
					}
					if n := out.dials.Load(); n != i+1 {
						t.Errorf("%d destinations dialed, want %d", n, i+1)
					}
					time.Sleep(every)
				}
			})
		})
	}
}

// askProxy is a peer that has sent CCB_PROXY_CONNECT and not yet said where to.
func askProxy(t *testing.T, b *bubbleBroker) *stream.Stream {
	t.Helper()
	sec := plaintextSec()
	sec.Command = ccb.CommandProxyConnect
	s := stream.NewStream(b.dial("198.51.100.1"))
	if _, err := security.NewAuthenticator(sec, s).ClientHandshake(t.Context()); err != nil {
		t.Fatal(err)
	}
	return s
}

// wantRefusal reads the broker's answer, which is to be a failure about what.
func wantRefusal(t *testing.T, who string, s *stream.Stream, what string) {
	t.Helper()
	ad, err := ccb.ReadControlAd(t.Context(), s)
	if err != nil || !strings.Contains(ccb.AdString(ad, ccb.AttrErrorString), what) {
		t.Errorf("%s: %v, %v; want a refusal about %q", who, ad, err, what)
	}
}

func relaysHeld(b *bubbleBroker) (n int) {
	synctest.Wait()
	b.srv.limits.mu.Lock()
	defer b.srv.limits.mu.Unlock()
	for k, v := range b.srv.limits.counts {
		if k.kind == kindSplices {
			n += v
		}
	}
	return n
}

// A proxy request counts against the limits before it says where to, is let go
// if it does not say, and is paid for though it says it wrong.
func TestProxyRequestLimitedBeforeItsAd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubbleBroker(t, Limits{Total: TotalLimits{MaxSplices: 2, ProxyConnect: Rate{PerSecond: 0.0001, Burst: 4}}},
			func(c *Config) { c.OutboundProxy = true })
		quiet := []*stream.Stream{askProxy(t, b), askProxy(t, b)}
		wantRefusal(t, "a third", askProxy(t, b), "broker-wide limit of 2 at once")

		time.Sleep(proxyAdTimeout)
		if n := relaysHeld(b); n != 0 {
			t.Errorf("%d relays held for peers that said nothing", n)
		}
		for _, s := range quiet {
			if _, err := s.GetConnection().Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Errorf("a peer that said nothing: %v, want its connection closed", err)
			}
		}

		s := askProxy(t, b)
		if err := ccb.WriteControlAd(t.Context(), s, ccb.NewAd(nil)); err != nil {
			t.Fatal(err)
		}
		wantRefusal(t, "an empty ad", s, "missing MyAddress")
		wantRefusal(t, "after the burst", askProxy(t, b), "broker-wide limit of 0.0001/s")
	})
}

// A job's flow is paid for by the jobs' share, and leaves the pool's whole.
func TestJobFlowMovesItsCharge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		once := Rate{PerSecond: 0.0001, Burst: 1}
		local, exit, _ := bubbleJobBrokers(t, Limits{}, Limits{Default: ClassLimits{ProxyConnect: once, MaxSplices: 1}})
		job, err := openFlow(t, local)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = job.Close() }()
		connect := func() (net.Conn, error) {
			return ccb.OutboundConnect(t.Context(), "192.0.2.100:9618", "<93.184.216.35:9618>",
				ccb.OutboundOptions{Security: plaintextSec(), Dial: exit.dialer("198.51.100.1")})
		}
		daemon, err := connect()
		if err != nil {
			t.Fatalf("a daemon from the same address: %v", err)
		}
		_ = daemon.Close()
		if _, err := connect(); err == nil {
			t.Error("a second daemon's connection, over the rate")
		}
	})
}

// The exit is done with a peer that asked what it does for jobs once it has
// said so, though the peer never reads it.
func TestJobCheckDoesNotLinger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, exit, _ := bubbleJobBrokers(t, Limits{}, Limits{})
		s := askProxy(t, exit)
		if err := ccb.WriteControlAd(t.Context(), s, ccb.NewAd(map[string]any{
			ccb.AttrMyAddress: jobTargetCheck, ccb.AttrClaimID: "x"})); err != nil {
			t.Fatal(err)
		}
		if _, err := ccb.ReadControlAd(t.Context(), s); err != nil {
			t.Fatal(err)
		}
		time.Sleep(jobExitAnswerTimeout)
		if n := relaysHeld(exit); n != 0 {
			t.Errorf("%d relays held", n)
		}
	})
}

func TestJobsLimitedByIdentity(t *testing.T) {
	lm := testLimiter(t, Limits{Total: TotalLimits{
		JobFlow: Rate{PerSecond: 0.004, Burst: 8}, MaxJobFlows: 8, JobIdentityShare: 25}})
	a, b := endpoint{noSource: true}.forJobOf("a@pool"), endpoint{noSource: true}.forJobOf("b@pool")
	for _, ep := range []endpoint{a, b} {
		for range 2 {
			if err := lm.take(t.Context(), kindProxyConnect, 0, ep); err != nil {
				t.Errorf("%s within its share: %v", ep.identity, err)
			}
			if _, err := lm.acquire(kindSplices, ep); err != nil {
				t.Errorf("%s within its share: %v", ep.identity, err)
			}
		}
		for _, err := range []error{lm.take(t.Context(), kindProxyConnect, 0, ep), second(lm.acquire(kindSplices, ep))} {
			if e := new(LimitError); !errors.As(err, &e) || e.Scope != "per-identity" || e.Source != ep.identity {
				t.Errorf("%s over its share: %v", ep.identity, err)
			}
		}
	}
	if len(lm.buckets) != 3 {
		t.Errorf("%d buckets, want the jobs' and each identity's", len(lm.buckets))
	}
	if lm.sweep(time.Now().Add(24 * time.Hour)); len(lm.buckets) != 1 {
		t.Errorf("%d buckets kept, want the jobs' only", len(lm.buckets))
	}
}

// identityShare is a configuration that sets CCB_LIMIT_JOB_IDENTITY_SHARE only.
func identityShare(v string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		if k != "CCB_LIMIT_JOB_IDENTITY_SHARE" {
			return "", false
		}
		return v, true
	}
}

func TestJobIdentityShare(t *testing.T) {
	for share, want := range map[string]int{"100": DefaultMaxJobFlows, "0": 0, "10": DefaultMaxJobFlows / 10} {
		l, err := LimitsFromConfig(identityShare(share))
		if got := identityCap(&l.Total, kindSplices); err != nil || got != want {
			t.Errorf("CCB_LIMIT_JOB_IDENTITY_SHARE = %s: %d flows, %v; want %d", share, got, err, want)
		}
	}
	if _, err := LimitsFromConfig(identityShare("101")); err == nil {
		t.Error("a share of 101 per cent is accepted")
	}
}

func second[T any](_ T, err error) error { return err }

// The identity a share is kept for is the one that authenticated.
func TestJobIdentity(t *testing.T) {
	serverSec, clientSec := tokenSecurity(t)
	synctest.Test(t, func(t *testing.T) {
		exit := newBubbleBroker(t, Limits{Total: TotalLimits{MaxJobFlows: 4, JobIdentityShare: 25}}, func(c *Config) {
			c.OutboundProxy, c.VPNExit, c.Security = true, true, serverSec()
			c.VPNAuthorizer = func(_, user string) bool { return strings.HasPrefix(user, "h-") }
		})
		exit.srv.outbound = &pipeOutbound{srv: exit.srv}
		var conns []net.Conn
		defer func() {
			for _, c := range conns {
				_ = c.Close()
			}
		}()
		open := func(user, target string) error {
			c, err := ccb.OutboundConnect(t.Context(), "192.0.2.100:9618", target,
				ccb.OutboundOptions{Security: clientSec(user), Dial: exit.dialer("198.51.100.1")})
			if err == nil {
				conns = append(conns, c)
			}
			return err
		}
		const flow = jobTargetTCP + "93.184.216.34:80"
		for _, user := range []string{"h-1", "h-2"} {
			if err := open(user, flow); err != nil {
				t.Errorf("%s: %v", user, err)
			}
			if err := open(user, flow); err == nil || !strings.Contains(err.Error(), "from "+user+"@"+tokenTrustDomain) {
				t.Errorf("%s, a second: %v", user, err)
			}
		}
		for _, target := range []string{flow, jobTargetUDP + "93.184.216.34:53", jobTargetCheck} {
			if err := open("condor", target); err == nil || !strings.Contains(err.Error(), "CCB_VPN_ALLOW") {
				t.Errorf("%s from a peer not permitted to: %v", target, err)
			}
		}
		if err := open("condor", "<93.184.216.35:9618>"); err != nil {
			t.Errorf("that peer's own connection: %v", err)
		}
	})
}

// An exit that names nobody who may send jobs' traffic refuses all of it.
func TestJobExitWithoutSenders(t *testing.T) {
	serverSec, clientSec := tokenSecurity(t)
	synctest.Test(t, func(t *testing.T) {
		exit := newBubbleBroker(t, Limits{}, func(c *Config) {
			c.OutboundProxy, c.VPNExit, c.Security = true, true, serverSec()
		})
		exit.srv.outbound = &pipeOutbound{srv: exit.srv}
		for _, target := range []string{jobTargetTCP + "93.184.216.34:80", jobTargetUDP + "93.184.216.34:53", jobTargetCheck} {
			c, err := ccb.OutboundConnect(t.Context(), "192.0.2.100:9618", target,
				ccb.OutboundOptions{Security: clientSec("h-1"), Dial: exit.dialer("198.51.100.1")})
			if err == nil {
				_ = c.Close()
			}
			if err == nil || !strings.Contains(err.Error(), "CCB_VPN_ALLOW") {
				t.Errorf("%s: %v", target, err)
			}
		}
	})
}
