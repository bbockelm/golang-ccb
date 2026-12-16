//go:build unix

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// check runs a broker with one limit or lockout set low, and drives a source
// past it. A check also confirms that a second source is served meanwhile.
type check struct {
	name   string
	config map[string]string
	run    func(ctx context.Context, p *pool, offender, bystander netip.Addr) error
}

// noLimits turns the per-source limits off, so a check meets only its own.
var noLimits = map[string]string{
	"CCB_LIMIT_CONNECT_RATE": "0", "CCB_LIMIT_REGISTER_RATE": "0", "CCB_LIMIT_REQUEST_RATE": "0",
	"CCB_LIMIT_MAX_PENDING": "0", "CCB_LIMIT_BAN_MODE": "off", "CCB_LIMIT_MAX_WAIT": "0",
}

var checks = []check{
	{"registration rate", map[string]string{"CCB_LIMIT_REGISTER_RATE": "5", "CCB_LIMIT_REGISTER_BURST": "20"}, checkRegisterRate},
	{"request rate", map[string]string{"CCB_LIMIT_REQUEST_RATE": "5", "CCB_LIMIT_REQUEST_BURST": "20"}, checkRate},
	{"connection rate", map[string]string{"CCB_LIMIT_CONNECT_RATE": "5", "CCB_LIMIT_CONNECT_BURST": "20"}, checkRate},
	{"registration cap", map[string]string{"CCB_LIMIT_MAX_REGISTRATIONS": "10"}, checkRegistrationCap},
	{"pending handshake cap", map[string]string{"CCB_LIMIT_MAX_PENDING": "10"}, checkPending},
	{"requests to one daemon", map[string]string{"CCB_LIMIT_TARGET_REQUEST_RATE": "2", "CCB_LIMIT_TARGET_REQUEST_BURST": "10"}, checkTargetRate},
	{"probe lockout", map[string]string{"CCB_LIMIT_BAN_MODE": "enforce", "CCB_LIMIT_PROBE_BAN_TIME": "3"}, checkProbeLockout},
	{"credential lockout", map[string]string{"CCB_LIMIT_BAN_MODE": "enforce", "CCB_LIMIT_AUTH_PENALTY_BURST": "10", "CCB_LIMIT_AUTH_BAN_TIME": "3"}, checkAuthLockout},
	{"vouched source is not locked out", map[string]string{"CCB_LIMIT_BAN_MODE": "enforce", "CCB_LIMIT_AUTH_PENALTY_BURST": "10", "CCB_LIMIT_AUTH_BAN_TIME": "60"}, checkVouched},
	{"observe mode refuses nothing", map[string]string{"CCB_LIMIT_BAN_MODE": "observe"}, checkNotLockedOut},
	{"class exempt from probe lockouts", map[string]string{
		"CCB_LIMIT_BAN_MODE": "enforce", "CCB_LIMIT_CLASSES": "LAB",
		"CCB_LIMIT_LAB_NETWORKS": "127.96.0.0/16", "CCB_LIMIT_LAB_PROBE_BAN": "false"}, checkNotLockedOut},
}

// runChecks runs every check on a broker of its own and reports how many
// failed.
func runChecks(ctx context.Context, w io.Writer, bin, dir string, creds *credentials) (failed int, err error) {
	for i, c := range checks {
		if err := runCheck(ctx, c, bin, filepath.Join(dir, fmt.Sprintf("check-%d", i)), creds); err != nil {
			failed++
			_, _ = fmt.Fprintf(w, "FAIL  %s: %v\n", c.name, err)
		} else {
			_, _ = fmt.Fprintf(w, "ok    %s\n", c.name)
		}
		if ctx.Err() != nil {
			return failed, ctx.Err()
		}
	}
	return failed, nil
}

func runCheck(ctx context.Context, c check, bin, dir string, creds *credentials) error {
	cfg := map[string]string{}
	for k, v := range noLimits {
		cfg[k] = v
	}
	for k, v := range c.config {
		cfg[k] = v
	}
	b, err := newBroker(bin, dir, creds, cfg, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := b.start(ctx); err != nil {
		return err
	}
	defer func() { _ = b.stop(syscall.SIGKILL) }()
	p := &pool{addr: b.addr, creds: creds, timeout: 10 * time.Second}
	p.begin()
	offender, bystander := source(attackerNet, 0), source(apNet, 0)

	// The bystander makes a request every 100 ms throughout, and must always
	// be answered.
	bctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	var refused string
	wg.Go(func() {
		for bctx.Err() == nil && refused == "" {
			if o := unknownRequest(ctx, p, bystander); o != notFound {
				refused = o
			}
			select {
			case <-bctx.Done():
			case <-time.After(100 * time.Millisecond):
			}
		}
	})
	err = c.run(ctx, p, offender, bystander)
	stop()
	wg.Wait()
	if err == nil && refused != "" {
		err = fmt.Errorf("another source was refused meanwhile: %s", refused)
	}
	return err
}

// newTarget returns a daemon at src; the caller registers and closes it.
func (p *pool) newTarget(src netip.Addr) *target {
	return &target{p: p, src: src, sec: p.creds.client(p.creds.good)}
}

// together runs f n times at once and returns how many gave want.
func together[T comparable](n int, want T, f func() T) (got int, took time.Duration) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := time.Now()
	for range n {
		wg.Go(func() {
			if f() == want {
				mu.Lock()
				got++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return got, time.Since(start)
}

// within checks an admitted count against a bucket of burst that fills at
// rate for took.
func within(got, burst int, rate float64, took time.Duration) error {
	most := burst + int(rate*took.Seconds()) + 1
	if got < burst || got > most {
		return fmt.Errorf("%d admitted in %v, want %d to %d", got, took.Round(time.Millisecond), burst, most)
	}
	return nil
}

func checkRegisterRate(ctx context.Context, p *pool, offender, _ netip.Addr) error {
	var mu sync.Mutex
	var held []*target
	defer func() {
		for _, t := range held {
			_ = t.cl.Close()
		}
	}()
	got, took := together(100, true, func() bool {
		t := p.newTarget(offender)
		if t.register(ctx) != nil {
			return false
		}
		mu.Lock()
		held = append(held, t)
		mu.Unlock()
		return true
	})
	if err := within(got, 20, 5, took); err != nil {
		return err
	}
	// Once the bucket has refilled a little, the source may register again.
	time.Sleep(time.Second)
	t := p.newTarget(offender)
	if err := t.register(ctx); err != nil {
		return fmt.Errorf("registering again after a second: %w", err)
	}
	return t.cl.Close()
}

// checkRate is for limits every request meets: 5 a second, burst 20.
func checkRate(ctx context.Context, p *pool, offender, _ netip.Addr) error {
	got, took := together(100, notFound, func() string { return unknownRequest(ctx, p, offender) })
	if err := within(got, 20, 5, took); err != nil {
		return err
	}
	time.Sleep(time.Second)
	if o := unknownRequest(ctx, p, offender); o != notFound {
		return fmt.Errorf("a request a second later: %s", o)
	}
	return nil
}

func checkRegistrationCap(ctx context.Context, p *pool, offender, _ netip.Addr) error {
	var held []*target
	defer func() {
		for _, t := range held {
			_ = t.cl.Close()
		}
	}()
	for range 20 {
		if t := p.newTarget(offender); t.register(ctx) == nil {
			held = append(held, t)
		}
	}
	if len(held) != 10 {
		return fmt.Errorf("%d registrations held, want 10", len(held))
	}
	// Closing one makes room for another.
	_ = held[0].cl.Close()
	held = held[1:]
	for range 50 {
		if t := p.newTarget(offender); t.register(ctx) == nil {
			held = append(held, t)
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("no room for another registration after one closed")
}

func checkPending(ctx context.Context, p *pool, offender, _ netip.Addr) error {
	var conns []net.Conn
	closeAll := func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	defer closeAll()
	for range 30 {
		c, err := dialRaw(ctx, offender, p.addr, p.timeout)
		if err != nil {
			return err
		}
		conns = append(conns, c)
	}
	time.Sleep(200 * time.Millisecond)
	open := 0
	for _, c := range conns {
		if heldOpen(c, 20*time.Millisecond) {
			open++
		}
	}
	if open != 10 {
		return fmt.Errorf("%d silent connections held open, want 10", open)
	}
	if o := unknownRequest(ctx, p, offender); o == notFound {
		return fmt.Errorf("served while at the cap")
	}
	closeAll()
	for range 50 {
		if unknownRequest(ctx, p, offender) == notFound {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("still refused after its connections closed")
}

func checkTargetRate(ctx context.Context, p *pool, offender, bystander netip.Addr) error {
	ctx, cancel := context.WithCancel(ctx)
	defer func() { cancel(); p.wg.Wait() }()
	p.reconnect = time.Second
	busy, quiet := p.newTarget(source(targetNet, 0)), p.newTarget(source(targetNet, 1))
	for _, t := range []*target{busy, quiet} {
		p.wg.Add(1)
		go t.run(ctx)
	}
	for busy.id() == "" || quiet.id() == "" {
		if ctx.Err() != nil {
			return fmt.Errorf("the daemons did not register")
		}
		time.Sleep(10 * time.Millisecond)
	}
	a, err := newAccessPoint(p, offender, 0)
	if err != nil {
		return err
	}
	defer func() { _ = a.ln.Close() }()
	got, took := together(60, "ok", func() string { o, _ := a.request(ctx, busy.id(), false); return o })
	if err := within(got, 10, 2, took); err != nil {
		return err
	}
	if o, _ := a.request(ctx, quiet.id(), false); o != "ok" {
		return fmt.Errorf("a request to another daemon: %s", o)
	}
	return nil
}

func lockedOut(ctx context.Context, p *pool, src netip.Addr) bool {
	return unknownRequest(ctx, p, src) != notFound
}

// checkLockout has offend offend until the source is locked out, then checks
// that the lockout of 3 s ends on time however often the source tries, and
// that the next one lasts twice as long.
func checkLockout(ctx context.Context, p *pool, offender netip.Addr, atMost int, offend func()) error {
	for _, want := range []time.Duration{3 * time.Second, 6 * time.Second} {
		n := 0
		for ; !lockedOut(ctx, p, offender); n++ {
			if n > atMost {
				return fmt.Errorf("not locked out after %d offenses", n)
			}
			offend()
			// The broker scores a connection just after ending it.
			time.Sleep(20 * time.Millisecond)
		}
		start := time.Now()
		for lockedOut(ctx, p, offender) {
			if time.Since(start) > 3*want {
				return fmt.Errorf("still locked out after %v, want %v", time.Since(start).Round(time.Second), want)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if d := time.Since(start); d < want*8/10 || d > want*13/10 {
			return fmt.Errorf("locked out for %v, want %v", d.Round(100*time.Millisecond), want)
		}
	}
	return nil
}

func checkProbeLockout(ctx context.Context, p *pool, offender, _ netip.Addr) error {
	return checkLockout(ctx, p, offender, 8, func() { garbage(ctx, p, offender) })
}

func checkAuthLockout(ctx context.Context, p *pool, offender, _ netip.Addr) error {
	return checkLockout(ctx, p, offender, 20, func() { badToken(ctx, p, offender) })
}

func checkVouched(ctx context.Context, p *pool, offender, _ netip.Addr) error {
	t := p.newTarget(offender)
	if err := t.register(ctx); err != nil {
		return err
	}
	defer func() { _ = t.cl.Close() }()
	for range 20 {
		if o := badToken(ctx, p, offender); o == "accepted" {
			return fmt.Errorf("a token signed with another key was accepted")
		}
	}
	if lockedOut(ctx, p, offender) {
		return fmt.Errorf("locked out while it held a registration")
	}
	return nil
}

func checkNotLockedOut(ctx context.Context, p *pool, offender, _ netip.Addr) error {
	for range 20 {
		garbage(ctx, p, offender)
	}
	if lockedOut(ctx, p, offender) {
		return fmt.Errorf("locked out")
	}
	return nil
}
