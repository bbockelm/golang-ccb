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
	exit = newBubbleBroker(t, atExit, func(c *Config) { c.OutboundProxy, c.VPNExit = true, true })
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
		// Asking whether the exit carries jobs is not a job's flow, and the exit
		// is done with it once it has answered.
		if _, err := local.srv.JobNetwork().Check(t.Context()); err != nil {
			t.Errorf("Check: %v", err)
		}
		synctest.Wait()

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
