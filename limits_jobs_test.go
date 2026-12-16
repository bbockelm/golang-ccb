package ccbserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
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
		Total: TotalLimits{ProxyConnect: Rate{PerSecond: 0.001, Burst: 6}, JobFlow: Rate{PerSecond: 100},
			Bandwidth: Rate{PerSecond: 1 << 30}},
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
	if n, m := len(lm.bandwidthFor(other)), len(lm.bandwidthFor(other.forJob())); n != 1 || m != 2 {
		t.Errorf("%d bandwidth limits on a daemon's relay and %d on a job's, want 1 and 2", n, m)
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
			"CCB_LIMIT_BANDWIDTH_TOTAL_RATE": "100M", "CCB_LIMIT_JOB_BANDWIDTH_TOTAL_RATE": "90M",
			"CCB_LIMIT_MAX_SPLICES_TOTAL": "1000"},
			rate(15, 25), rate(50<<20, 50<<20), 500},
		{"burst over half of the whole", map[string]string{"CCB_LIMIT_PROXY_CONNECT_TOTAL_RATE": "2000",
			"CCB_LIMIT_BANDWIDTH_TOTAL_RATE": "100M", "CCB_LIMIT_JOB_BANDWIDTH_TOTAL_RATE": "10M",
			"CCB_LIMIT_JOB_BANDWIDTH_TOTAL_BURST": "90M"},
			rate(500, 1000), rate(10<<20, 50<<20), DefaultMaxJobFlows},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, err := LimitsFromConfig(func(k string) (string, bool) { v, ok := tc.knobs[k]; return v, ok })
			if err != nil {
				t.Fatal(err)
			}
			if got := jobRate(&l.Total, kindProxyConnect); got.PerSecond != tc.flow.PerSecond || tc.flow.Burst != 0 && got.Burst != tc.flow.Burst {
				t.Errorf("flows opened: %+v, want %+v", got, tc.flow)
			}
			if got := jobRate(&l.Total, kindBandwidth); got.PerSecond != tc.bw.PerSecond || tc.bw.Burst != 0 && got.Burst != tc.bw.Burst {
				t.Errorf("bandwidth: %+v, want %+v", got, tc.bw)
			}
			if got := jobCap(&l.Total, kindSplices); got != tc.flowsHeld {
				t.Errorf("flows at once: %d, want %d", got, tc.flowsHeld)
			}
		})
	}
}

// With the jobs' share of the exit used up, the next job's flow is refused and
// counted, and a daemon's connection through the same exit still works.
func TestJobsDoNotStarveDaemons(t *testing.T) {
	host := nonLoopbackIPv4(t)
	served := make(chan struct{}, 1)
	target, stop := startCedarDialTarget(t, host, served)
	defer stop()
	silent, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	allow, _ := ParseJobAllowlist([]string{host})
	local, exit, _, _ := jobBrokers(t, func(c *Config) {
		c.VPNTargetAllowlist = allow
		// One for a job, and as the exit may not have let go of the question
		// yet when the daemon connects, one for each of those.
		c.Limits = Limits{Total: TotalLimits{MaxSplices: 3}}
	})
	flow := JobFlow{Network: "tcp", Dst: netip.MustParseAddrPort(silent.Addr().String())}

	ctx, cancel := context.WithCancel(t.Context())
	near, far := net.Pipe()
	defer func() { _ = near.Close() }()
	opened, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		_ = local.JobNetwork().Relay(ctx, flow, func() (net.Conn, error) { close(opened); return far, nil })
	}()
	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("the first flow did not open")
	}

	err = local.JobNetwork().Relay(t.Context(), flow, func() (net.Conn, error) {
		return nil, errors.New("a second flow opened")
	})
	if err == nil || !strings.Contains(err.Error(), "rate limited") {
		t.Errorf("a second flow: %v", err)
	}
	waitFor(t, "the refused flow to be counted", func() bool { return stat(t, exit, "CCBVPNFlowsFailed") == 1 })
	if _, err := local.JobNetwork().Check(t.Context()); err != nil {
		t.Errorf("asking whether the exit carries jobs: %v", err)
	}
	if err := outboundDCNop(t.Context(), exit.cfg.PublicAddress, "<"+target+">"); err != nil {
		t.Errorf("a daemon's connection: %v", err)
	}
	cancel()
	<-done
}

// Both brokers hold jobs to their rate, the exit before it dials.
func TestJobFlowRate(t *testing.T) {
	host := nonLoopbackIPv4(t)
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	allow, _ := ParseJobAllowlist([]string{host})
	flow := JobFlow{Network: "tcp", Dst: netip.MustParseAddrPort(ln.Addr().String())}
	p, err := compilePolicy(Limits{Total: TotalLimits{JobFlow: Rate{PerSecond: 0.001, Burst: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"the jobs' host", "the exit"} {
		t.Run(at, func(t *testing.T) {
			local, exit, _, _ := jobBrokers(t, func(c *Config) { c.VPNTargetAllowlist = allow })
			limited := exit
			if at != "the exit" {
				limited = local
			}
			limited.limits.setPolicy(p)
			opened := errors.New("the flow opened")
			relay := func() error {
				return local.JobNetwork().Relay(t.Context(), flow, func() (net.Conn, error) { return nil, opened })
			}
			if err := relay(); !errors.Is(err, opened) {
				t.Fatalf("the first flow: %v", err)
			}
			if err := relay(); err == nil || !strings.Contains(err.Error(), "jobs' limit") {
				t.Errorf("a flow over the rate: %v", err)
			}
		})
	}
}
