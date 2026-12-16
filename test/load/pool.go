//go:build unix

package main

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// heartbeatInterval is how often a C++ daemon sends ALIVE.
const heartbeatInterval = 20 * time.Minute

// target is one simulated daemon registered with the broker.
type target struct {
	p   *pool
	src netip.Addr
	sec *security.SecurityConfig

	mu      sync.Mutex // guards what follows, and writes to the broker
	cl      *client.HTCondorClient
	contact string
	cookie  string
	lostAt  time.Time // when the broker last dropped the registration
}

// pool is the simulated daemons and access points.
type pool struct {
	addr      string // the broker's
	creds     *credentials
	timeout   time.Duration
	reconnect time.Duration // wait after a lost or failed registration
	jitter    time.Duration // added at random to reconnect

	targets   []*target
	connected counter

	phase atomic.Pointer[phase]
	wg    sync.WaitGroup
}

// phase is what happened during one part of a run.
type phase struct {
	start         time.Time
	registrations *tally
	requests      *tally
	lost          counter // registrations the broker dropped
	mu            sync.Mutex
	back          []time.Duration // for each daemon registered again, how long it was not
	changedID     counter         // daemons that came back under another ccbid
}

func newPhase() *phase {
	return &phase{start: time.Now(), registrations: newTally(), requests: newTally()}
}

func (p *pool) begin() *phase {
	ph := newPhase()
	p.phase.Store(ph)
	return ph
}

// register registers t once, keeping its ccbid if it had one.
func (t *target) register(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, t.p.timeout)
	defer cancel()
	start := time.Now()
	err := t.tryRegister(ctx)
	t.p.phase.Load().registrations.add(classify(err), time.Since(start))
	return err
}

func (t *target) tryRegister(ctx context.Context) error {
	cl, err := dialCommand(ctx, t.src, t.p.addr, ccb.CommandRegister, t.sec, t.p.timeout)
	if err != nil {
		return err
	}
	ad := map[string]any{ccb.AttrCommand: ccb.CommandRegister, ccb.AttrName: t.name()}
	old := t.contact
	if old != "" {
		ad[ccb.AttrCCBID], ad[ccb.AttrClaimID] = old, t.cookie
	}
	if err := ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(ad)); err != nil {
		_ = cl.Close()
		return err
	}
	reply, err := ccb.ReadControlAd(ctx, cl.GetStream())
	if err != nil {
		_ = cl.Close()
		return err
	}
	contact := ccb.AdString(reply, ccb.AttrCCBID)
	if contact == "" {
		_ = cl.Close()
		return fmt.Errorf("registration reply without a ccbid: %s", ccb.AdString(reply, ccb.AttrErrorString))
	}
	if ph := t.p.phase.Load(); old != "" {
		if contact != old {
			ph.changedID.Add(1)
		}
		ph.mu.Lock()
		ph.back = append(ph.back, time.Since(t.lostAt))
		ph.mu.Unlock()
	}
	t.mu.Lock()
	t.cl, t.contact, t.cookie = cl, contact, ccb.AdString(reply, ccb.AttrClaimID)
	t.mu.Unlock()
	return nil
}

// name is what the broker logs t as: its address, or this machine's name if
// the system chooses the address.
func (t *target) name() string {
	if t.src.IsValid() {
		return "load " + t.src.String()
	}
	host, err := os.Hostname()
	if err != nil {
		host = "unknown host"
	}
	return "load " + host
}

// run keeps t registered until ctx ends, as a daemon's CCB client does: after
// losing the broker, or failing to register, it waits and tries again.
func (t *target) run(ctx context.Context) {
	defer t.p.wg.Done()
	for ctx.Err() == nil {
		if t.register(ctx) == nil {
			t.p.connected.Add(1)
			t.serve(ctx)
			t.lostAt = time.Now()
			t.p.connected.Add(-1)
			if ctx.Err() == nil {
				t.p.phase.Load().lost.Add(1)
			}
		}
		wait := t.p.reconnect
		if t.p.jitter > 0 {
			wait += rand.N(t.p.jitter)
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

func (t *target) serve(ctx context.Context) {
	s := t.cl.GetStream()
	stop := context.AfterFunc(ctx, func() { _ = t.cl.Close() })
	defer stop()
	defer func() { _ = t.cl.Close() }()
	beat := time.AfterFunc(heartbeatInterval, func() { t.heartbeat(ctx) })
	defer beat.Stop()
	for {
		ad, err := ccb.ReadControlAd(ctx, s)
		if err != nil {
			return
		}
		if cmd, _ := ccb.AdInt(ad, ccb.AttrCommand); cmd == ccb.CommandRequest {
			go t.answer(ctx, ccb.AdString(ad, ccb.AttrMyAddress), ccb.AdString(ad, ccb.AttrClaimID), ccb.AdString(ad, ccb.AttrRequestID))
		}
	}
}

func (t *target) write(ctx context.Context, fields map[string]any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = ccb.WriteControlAd(ctx, t.cl.GetStream(), ccb.NewAd(fields))
}

func (t *target) heartbeat(ctx context.Context) {
	if ctx.Err() == nil {
		t.write(ctx, map[string]any{ccb.AttrCommand: ccb.CommandAlive})
	}
}

// answer connects back to a requester and reports how that went.
func (t *target) answer(ctx context.Context, addr, connectID, requestID string) {
	ctx, cancel := context.WithTimeout(ctx, t.p.timeout)
	defer cancel()
	result := map[string]any{ccb.AttrClaimID: connectID, ccb.AttrRequestID: requestID, ccb.AttrMyAddress: addr, ccb.AttrResult: true}
	conn, err := dialRaw(ctx, t.src, strings.Trim(addr, "<>"), t.p.timeout)
	if err == nil {
		err = ccb.WriteReverseConnect(ctx, stream.NewStream(conn), connectID, requestID, addr)
		// The requester closes first, so its side keeps the TIME_WAIT.
		go func() {
			_ = conn.SetReadDeadline(time.Now().Add(t.p.timeout))
			_, _ = conn.Read(make([]byte, 1))
			_ = conn.Close()
		}()
	}
	if err != nil {
		result[ccb.AttrResult], result[ccb.AttrErrorString] = false, "failed to connect: "+classify(err)
	}
	t.write(ctx, result)
}

// accessPoint makes requests from one address, and takes the connections
// back that they ask for.
type accessPoint struct {
	p     *pool
	src   netip.Addr
	ln    net.Listener
	sec   *security.SecurityConfig // the schedd's: resumes one session
	fresh float64                  // share of requests from a process with no session

	mu      sync.Mutex
	waiting map[string]chan struct{} // by connect id
}

func newAccessPoint(p *pool, src netip.Addr, fresh float64) (*accessPoint, error) {
	// With no address of its own it listens on loopback, which the pool's
	// targets can reach: they are in this process.
	host := src
	if !host.IsValid() {
		host = netip.MustParseAddr("127.0.0.1")
	}
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(host, 0).String())
	if err != nil {
		return nil, err
	}
	a := &accessPoint{p: p, src: src, ln: ln, sec: p.creds.client(p.creds.good), fresh: fresh, waiting: map[string]chan struct{}{}}
	go a.accept()
	return a, nil
}

func (a *accessPoint) accept() {
	for {
		c, err := a.ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = c.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), a.p.timeout)
			defer cancel()
			_ = c.SetDeadline(time.Now().Add(a.p.timeout))
			msg := message.NewMessageFromStream(stream.NewStream(c))
			cmd, err := msg.GetInt(ctx)
			if err != nil {
				return
			}
			ad, err := ccb.ReadReverseConnectAd(ctx, msg, cmd)
			if err != nil {
				return
			}
			a.mu.Lock()
			ch := a.waiting[ccb.AdString(ad, ccb.AttrClaimID)]
			delete(a.waiting, ccb.AdString(ad, ccb.AttrClaimID))
			a.mu.Unlock()
			if ch != nil {
				close(ch)
			}
		}()
	}
}

// notFound is the outcome of a request for a ccbid nothing is registered
// under, when that is what was asked for.
const notFound = "unknown ccbid, refused"

// request asks for a connection from ccbid and returns the outcome: "ok" once
// the target has connected back and the broker has said so.
func (a *accessPoint) request(ctx context.Context, ccbid string, unknown bool) (outcome string, err error) {
	ctx, cancel := context.WithTimeout(ctx, a.p.timeout)
	defer cancel()
	sec := a.sec
	if rand.Float64() < a.fresh {
		sec = a.p.creds.client(a.p.creds.good)
	}
	connectID, err := ccb.GenerateConnectID()
	if err != nil {
		return "", err
	}
	back := make(chan struct{})
	a.mu.Lock()
	a.waiting[connectID] = back
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		delete(a.waiting, connectID)
		a.mu.Unlock()
	}()

	cl, err := dialCommand(ctx, a.src, a.p.addr, ccb.CommandRequest, sec, a.p.timeout)
	if err != nil {
		return "broker: " + classify(err), err
	}
	defer func() { _ = cl.Close() }()
	if err := ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(map[string]any{
		ccb.AttrCCBID: ccbid, ccb.AttrClaimID: connectID, ccb.AttrName: "load",
		ccb.AttrMyAddress: "<" + a.ln.Addr().String() + ">",
	})); err != nil {
		return "broker: " + classify(err), err
	}
	reply, err := ccb.ReadControlAd(ctx, cl.GetStream())
	if err != nil {
		return "broker: " + classify(err), err
	}
	if ok, _ := ccb.AdBool(reply, ccb.AttrResult); !ok {
		if unknown {
			return notFound, nil
		}
		msg := ccb.AdString(reply, ccb.AttrErrorString)
		return "refused: " + stripNumbers(msg), fmt.Errorf("%s", msg)
	}
	select {
	case <-back:
		return "ok", nil
	case <-ctx.Done():
		return "no connection back", ctx.Err()
	}
}

// stripNumbers replaces runs of digits, so messages that differ only in an id
// or address count as one.
func stripNumbers(s string) string {
	var b strings.Builder
	in := false
	for _, r := range s {
		digit := r >= '0' && r <= '9'
		if digit && !in {
			b.WriteByte('N')
		}
		if !digit {
			b.WriteRune(r)
		}
		in = digit
	}
	return b.String()
}

// id returns t's ccbid, or "" before it has one.
func (t *target) id() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, id, _ := strings.Cut(t.contact, "#")
	return id
}

// requestLoop makes rate requests a second, spread over aps, until ctx ends.
func (p *pool) requestLoop(ctx context.Context, aps []*accessPoint, rate, unknownShare float64) {
	defer p.wg.Done()
	if rate <= 0 {
		return
	}
	every := time.Duration(float64(time.Second) / rate)
	next := time.Now()
	for n := 0; ; n++ {
		next = next.Add(every)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		id := p.targets[rand.IntN(len(p.targets))].id()
		unknown := id == "" || rand.Float64() < unknownShare
		if unknown {
			id = fmt.Sprint(uint64(1)<<40 + rand.Uint64N(1<<40))
		}
		a := aps[n%len(aps)]
		p.wg.Go(func() {
			ph, start := p.phase.Load(), time.Now()
			outcome, _ := a.request(ctx, id, unknown)
			if ctx.Err() == nil {
				ph.requests.add(outcome, time.Since(start))
			}
		})
	}
}
