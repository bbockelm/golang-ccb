//go:build unix

// Command load drives an htc-ccb broker as a large pool would. See README.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

type options struct {
	targets, sources, aps, attackers int
	natShare, registerRate           float64
	requestRate, unknownShare, fresh float64
	duration, reconnect, jitter      time.Duration
	timeout, down, recoverWithin     time.Duration
	restarts                         int
	kill                             bool
	attack, broker, tokenFile        string
	bin, dir, memLimit, jsonFile     string
	maxFailed                        float64
	config                           settings
}

// settings collects repeated -config KEY=VALUE flags.
type settings map[string]string

func (s settings) String() string { return "" }
func (s settings) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok {
		return errors.New("want KEY=VALUE")
	}
	s[strings.TrimSpace(k)] = strings.TrimSpace(val)
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// cedar logs each step of each handshake.
	slog.SetDefault(slog.New(slog.DiscardHandler))
	// It also prints a line to standard output for each token it fails to
	// authenticate with, which is every badtoken attempt.
	out := os.Stdout
	if null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		os.Stdout = null
	}
	ok, err := run(ctx, os.Args[1:], out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load:", err)
		os.Exit(2)
	}
	if !ok {
		os.Exit(1)
	}
}

// errUsage is returned for a missing or unknown subcommand.
var errUsage = errors.New(`usage: load pool [flags]    hold registrations and make requests
             load limits [flags]  check each rate limit and lockout`)

// run runs one subcommand and reports whether everything it checks passed.
func run(ctx context.Context, args []string, w io.Writer) (bool, error) {
	if len(args) == 0 {
		return false, errUsage
	}
	o := options{config: settings{}}
	fs := flag.NewFlagSet("load "+args[0], flag.ContinueOnError)
	fs.StringVar(&o.bin, "bin", "", "the htc-ccb to run (default: build the one in this tree)")
	fs.StringVar(&o.dir, "dir", "", "where to keep the broker's files and logs (default: a temporary directory, removed if all passes)")
	if args[0] == "pool" {
		fs.IntVar(&o.targets, "targets", 1000, "daemons to register")
		fs.IntVar(&o.sources, "sources", 250, "addresses the daemons register from")
		fs.Float64Var(&o.natShare, "nat-share", 0, "share of the daemons behind one more address, as a NAT")
		fs.Float64Var(&o.registerRate, "register-rate", 500, "registrations a second while starting")
		fs.IntVar(&o.aps, "aps", 10, "access points making requests")
		fs.Float64Var(&o.requestRate, "request-rate", 40, "requests a second, all access points together")
		fs.Float64Var(&o.unknownShare, "unknown-share", 0.17, "share of requests for a ccbid nothing is registered under")
		fs.Float64Var(&o.fresh, "fresh-share", 0.5, "share of requests that authenticate anew, as a shadow's does")
		fs.DurationVar(&o.duration, "duration", time.Minute, "how long to hold the steady load")
		fs.IntVar(&o.restarts, "restarts", 0, "broker restarts after the steady load")
		fs.DurationVar(&o.down, "down", 0, "how long the broker stays down in a restart")
		fs.BoolVar(&o.kill, "kill", false, "restart with SIGKILL in place of SIGTERM")
		fs.DurationVar(&o.recoverWithin, "recover-within", 10*time.Minute, "longest wait for every daemon to register again")
		fs.DurationVar(&o.reconnect, "reconnect", time.Minute, "a daemon's wait before registering again (CCB_RECONNECT_TIME)")
		fs.DurationVar(&o.jitter, "jitter", 0, "random addition to -reconnect; a C++ daemon has none")
		fs.DurationVar(&o.timeout, "timeout", time.Minute, "limit on each registration and request")
		fs.StringVar(&o.attack, "attack", "", "unwanted traffic, as garbage=50,badtoken=20,idle=10,flood=100 attempts a second")
		fs.IntVar(&o.attackers, "attackers", 50, "addresses the unwanted traffic comes from")
		fs.StringVar(&o.memLimit, "gomemlimit", "", "GOMEMLIMIT for the broker")
		fs.Float64Var(&o.maxFailed, "max-failed", 0.002, "share of requests to registered daemons that may fail")
		fs.StringVar(&o.broker, "broker", "", "host:port of a broker already running, in place of starting one")
		fs.StringVar(&o.tokenFile, "token-file", "", "a token -broker accepts for registering")
		fs.StringVar(&o.jsonFile, "json", "", "write the results here as JSON")
		fs.Var(o.config, "config", "KEY=VALUE for the broker's configuration; may be repeated")
	}
	switch args[0] {
	case "pool", "limits":
	default:
		return false, errUsage
	}
	if err := fs.Parse(args[1:]); err != nil {
		return false, err
	}
	if o.broker != "" {
		return runPool(ctx, w, o, nil, nil)
	}

	dir, temporary := o.dir, o.dir == ""
	if temporary {
		var err error
		if dir, err = os.MkdirTemp("", "ccb-load-"); err != nil {
			return false, err
		}
	}
	creds, err := newCredentials(dir)
	if err != nil {
		return false, err
	}
	if o.bin == "" {
		o.bin = filepath.Join(dir, "htc-ccb")
		if out, err := exec.Command("go", "build", "-o", o.bin, "github.com/bbockelm/golang-ccb/cmd/htc-ccb").CombinedOutput(); err != nil {
			return false, fmt.Errorf("building htc-ccb: %w\n%s", err, out)
		}
	}
	var ok bool
	if args[0] == "limits" {
		failed, rerr := runChecks(ctx, w, o.bin, dir, creds)
		ok, err = failed == 0, rerr
	} else {
		b, berr := newBroker(o.bin, dir, creds, o.config, brokerEnv(o))
		if berr != nil {
			return false, berr
		}
		ok, err = runPool(ctx, w, o, b, creds)
	}
	if temporary {
		if ok && err == nil {
			_ = os.RemoveAll(dir)
		} else {
			_, _ = fmt.Fprintln(w, "the broker's files are in", dir)
		}
	}
	return ok, err
}

func brokerEnv(o options) []string {
	if o.memLimit == "" {
		return nil
	}
	return []string{"GOMEMLIMIT=" + o.memLimit}
}

// remoteCredentials are those for a broker this process did not start: the
// token in path, and none that the broker refuses.
func remoteCredentials(path string) (*credentials, error) {
	tok, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return &credentials{good: strings.TrimSpace(string(tok)), clientVersion: clientVersion}, nil
}

// prepareRemote checks o for a broker already running, and returns the
// credentials for it.
func prepareRemote(o *options) (*credentials, error) {
	switch {
	case o.attack != "":
		return nil, errors.New("-attack is only for a broker this command starts")
	case o.restarts > 0:
		return nil, errors.New("-restarts is only for a broker this command starts")
	case len(o.config) > 0:
		return nil, errors.New("-config is only for a broker this command starts")
	case o.tokenFile == "":
		return nil, errors.New("-broker needs -token-file")
	}
	o.sources, o.natShare = 0, 0
	return remoteCredentials(o.tokenFile)
}

// report is the outcome of a run, for -json.
type report struct {
	Broker  string        `json:"broker"`
	Phases  []phaseReport `json:"phases"`
	Passed  bool          `json:"passed"`
	Reasons []string      `json:"failures,omitempty"`
}

type phaseReport struct {
	Name          string         `json:"name"`
	Start         time.Time      `json:"start"`
	Seconds       float64        `json:"seconds"`
	Connected     int64          `json:"connected"`
	Registrations map[string]int `json:"registrations"`
	Requests      map[string]int `json:"requests"`
	Lost          int64          `json:"lost"`
	Back          int            `json:"back"`
	ChangedID     int64          `json:"changed_ccbid"`
	BackP50       float64        `json:"back_p50_seconds,omitempty"`
	BackMax       float64        `json:"back_max_seconds,omitempty"`
	RequestP50    float64        `json:"request_p50_seconds,omitempty"`
	RequestP99    float64        `json:"request_p99_seconds,omitempty"`
	PeakRSS       int64          `json:"broker_peak_rss_bytes,omitempty"`
	PeakFDs       int            `json:"broker_peak_fds,omitempty"`
	CPU           float64        `json:"broker_cores,omitempty"`
}

// runner is one pool run.
type runner struct {
	o   options
	w   io.Writer
	b   *broker // nil for a broker already running
	p   *pool
	rep report
}

func (r *runner) printf(format string, args ...any) { _, _ = fmt.Fprintf(r.w, format, args...) }

func (r *runner) fail(format string, args ...any) {
	s := fmt.Sprintf(format, args...)
	r.rep.Reasons = append(r.rep.Reasons, s)
	r.printf("FAIL  %s\n", s)
}

// during runs a phase until wait returns, printing progress, then reports it.
func (r *runner) during(name string, ph *phase, wait func() error) error {
	var peak usage
	var first usage
	var lastCPU time.Duration
	sample := func() usage {
		if r.b == nil || !r.b.running() {
			return usage{}
		}
		u := r.b.usage()
		peak.rss, peak.fds = max(peak.rss, u.rss), max(peak.fds, u.fds)
		return u
	}
	first = sample()
	lastCPU = first.cpu
	const every = 10 * time.Second
	done := make(chan error, 1)
	go func() { done <- wait() }()
	tick := time.NewTicker(every)
	defer tick.Stop()
	var err error
	var cpuUsed time.Duration
loop:
	for {
		select {
		case err = <-done:
			break loop
		case <-tick.C:
			u := sample()
			step := u.cpu - lastCPU
			if step < 0 { // a new process
				step = u.cpu
			}
			cpuUsed, lastCPU = cpuUsed+step, u.cpu
			r.printf("%-8s %6s  connected %d  requests %d", name, time.Since(ph.start).Round(time.Second),
				r.p.connected.Load(), ph.requests.total())
			if r.b != nil {
				r.printf("  broker: %d MiB, %d fds, %.2f cores", u.rss>>20, u.fds, step.Seconds()/every.Seconds())
			}
			r.printf("\n")
		}
	}
	u := sample()
	if step := u.cpu - lastCPU; step > 0 {
		cpuUsed += step
	}
	r.summarize(name, ph, peak, cpuUsed)
	return err
}

func (r *runner) summarize(name string, ph *phase, peak usage, cpu time.Duration) {
	took := time.Since(ph.start)
	ph.mu.Lock()
	back := slices.Clone(ph.back)
	ph.mu.Unlock()
	slices.Sort(back)
	pr := phaseReport{Name: name, Start: ph.start, Seconds: took.Seconds(), Connected: r.p.connected.Load(),
		Registrations: ph.registrations.counts(), Requests: ph.requests.counts(),
		Lost: ph.lost.Load(), Back: len(back), ChangedID: ph.changedID.Load(),
		PeakRSS: peak.rss, PeakFDs: peak.fds, CPU: cpu.Seconds() / took.Seconds()}
	r.printf("== %s, %v\n", name, took.Round(time.Second))
	ph.registrations.print(r.w, "registrations")
	ph.requests.print(r.w, "requests")
	if len(back) > 0 {
		pr.BackP50, pr.BackMax = percentile(back, 50).Seconds(), back[len(back)-1].Seconds()
		r.printf("  %-14s %d lost, %d back, %d with another ccbid\n", "broker lost", pr.Lost, pr.Back, pr.ChangedID)
		r.printf("  %-14s %s\n", "  away for", latencies(back))
	}
	if l := ph.requests.sorted(); len(l) > 0 {
		pr.RequestP50, pr.RequestP99 = percentile(l, 50).Seconds(), percentile(l, 99).Seconds()
	}
	if peak.rss > 0 {
		r.printf("  %-14s peak %d MiB, %d fds; %.2f cores on average\n", "broker", peak.rss>>20, peak.fds, pr.CPU)
	}
	r.rep.Phases = append(r.rep.Phases, pr)
}

// runPool runs the pool subcommand on b, or on o.broker if b is nil.
func runPool(ctx context.Context, w io.Writer, o options, b *broker, creds *credentials) (bool, error) {
	r := &runner{o: o, w: w, b: b}
	addr := o.broker
	if b == nil {
		var err error
		if creds, err = prepareRemote(&r.o); err != nil {
			return false, err
		}
	} else {
		if err := b.start(ctx); err != nil {
			return false, err
		}
		defer func() { _ = b.stop(syscall.SIGTERM) }()
		addr = b.addr
	}
	attack, err := parseAttacks(o.attack)
	if err != nil {
		return false, err
	}
	if o.targets < 1 || o.aps < 1 || o.attackers < 1 || (b != nil && o.sources < 1) {
		return false, errors.New("-targets, -sources, -aps and -attackers must be at least 1")
	}
	r.rep.Broker = addr
	r.p = &pool{addr: addr, creds: creds, timeout: o.timeout, reconnect: o.reconnect, jitter: o.jitter}

	ctx, cancel := context.WithCancel(ctx)
	defer func() { cancel(); r.p.wg.Wait() }()
	err = r.phases(ctx, attack)
	if b != nil && !b.running() {
		r.fail("the broker exited")
	}
	r.rep.Passed = len(r.rep.Reasons) == 0 && err == nil
	if r.rep.Passed {
		r.printf("PASS\n")
	}
	if o.jsonFile != "" {
		out, jerr := json.MarshalIndent(r.rep, "", "  ")
		if jerr == nil {
			jerr = os.WriteFile(o.jsonFile, append(out, '\n'), 0o600)
		}
		err = errors.Join(err, jerr)
	}
	return r.rep.Passed, err
}

func (r *runner) phases(ctx context.Context, attack map[string]float64) error {
	if err := r.startUp(ctx); err != nil {
		return err
	}
	aps, err := r.accessPoints()
	if err != nil {
		return err
	}
	defer func() {
		for _, a := range aps {
			_ = a.ln.Close()
		}
	}()
	steady := r.p.begin()
	r.p.wg.Add(1)
	go r.p.requestLoop(ctx, aps, r.o.requestRate, r.o.unknownShare)
	unwanted := map[string]*tally{}
	for kind, rate := range attack {
		unwanted[kind] = newTally()
		r.p.wg.Add(1)
		go r.p.attackLoop(ctx, kind, rate, r.o.attackers, unwanted[kind])
	}
	if err := r.during("steady", steady, func() error { return sleep(ctx, r.o.duration) }); err != nil {
		return err
	}
	r.checkSteady(steady)
	for i := range r.o.restarts {
		if err := r.restart(ctx, i+1); err != nil {
			return err
		}
	}
	for kind, t := range unwanted {
		t.print(r.w, kind)
	}
	return nil
}

// startUp registers every daemon, at the starting rate.
func (r *runner) startUp(ctx context.Context) error {
	ph := r.p.begin()
	gap := time.Duration(float64(time.Second) / max(r.o.registerRate, 0.001))
	nat := int(r.o.natShare * float64(r.o.targets))
	for i := range r.o.targets {
		src := netip.Addr{}
		switch {
		case r.o.sources == 0:
		case i < nat:
			src = source(targetNet, r.o.sources)
		default:
			src = source(targetNet, i%r.o.sources)
		}
		r.p.targets = append(r.p.targets, r.p.newTarget(src))
	}
	return r.during("start", ph, func() error {
		next := time.Now()
		for _, t := range r.p.targets {
			next = next.Add(gap)
			if err := sleep(ctx, time.Until(next)); err != nil {
				return err
			}
			r.p.wg.Add(1)
			go t.run(ctx)
		}
		return r.allConnected(ctx, r.o.recoverWithin)
	})
}

func (r *runner) accessPoints() ([]*accessPoint, error) {
	var aps []*accessPoint
	for i := range r.o.aps {
		src := netip.Addr{}
		if r.o.sources > 0 {
			src = source(apNet, i)
		}
		a, err := newAccessPoint(r.p, src, r.o.fresh)
		if err != nil {
			return nil, err
		}
		aps = append(aps, a)
	}
	return aps, nil
}

// allConnected waits for every daemon to be registered.
func (r *runner) allConnected(ctx context.Context, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for int(r.p.connected.Load()) < len(r.p.targets) {
		if time.Now().After(deadline) {
			r.fail("%d of %d daemons registered within %v", r.p.connected.Load(), len(r.p.targets), limit)
			return nil
		}
		if err := sleep(ctx, 50*time.Millisecond); err != nil {
			return err
		}
	}
	return nil
}

func (r *runner) checkSteady(ph *phase) {
	if n := ph.lost.Load(); n > 0 {
		r.fail("the broker dropped %d registrations under steady load", n)
	}
	served := ph.requests.total() - ph.requests.count(notFound)
	if bad := served - ph.requests.count("ok"); served > 0 && float64(bad) > r.o.maxFailed*float64(served) {
		r.fail("%d of %d requests to registered daemons failed (%.2f%%), more than %.2f%%",
			bad, served, 100*float64(bad)/float64(served), 100*r.o.maxFailed)
	}
}

// restart stops the broker, starts it again, and waits for every daemon to
// return under the ccbid it had.
func (r *runner) restart(ctx context.Context, n int) error {
	ph := r.p.begin()
	err := r.during(fmt.Sprintf("restart %d", n), ph, func() error {
		sig := syscall.SIGTERM
		if r.o.kill {
			sig = syscall.SIGKILL
		}
		start := time.Now()
		if err := r.b.stop(sig); err != nil {
			r.fail("%v", err)
		}
		stopped := time.Since(start)
		if err := sleep(ctx, r.o.down); err != nil {
			return err
		}
		start = time.Now()
		if err := r.b.start(ctx); err != nil {
			return err
		}
		r.printf("broker stopped in %v and started in %v\n", stopped.Round(time.Millisecond), time.Since(start).Round(time.Millisecond))
		// Every daemon has to notice before it counts as back.
		for int(ph.lost.Load()) < len(r.p.targets) && time.Since(start) < time.Minute {
			if err := sleep(ctx, 50*time.Millisecond); err != nil {
				return err
			}
		}
		return r.allConnected(ctx, r.o.recoverWithin)
	})
	if c := ph.changedID.Load(); c > 0 {
		r.fail("%d daemons came back under another ccbid", c)
	}
	return err
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
