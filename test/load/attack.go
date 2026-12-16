//go:build unix

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/htcondor/cedar/ccb"
)

// attacks are the kinds of unwanted traffic. Each makes one attempt on the
// broker from src and returns its outcome.
var attacks = map[string]func(ctx context.Context, p *pool, src netip.Addr) string{
	"garbage":  garbage,
	"badtoken": badToken,
	"idle":     idle,
	"flood":    flood,
}

// garbage sends an HTTP request, as a scanner does.
func garbage(ctx context.Context, p *pool, src netip.Addr) string {
	c, err := dialRaw(ctx, src, p.addr, p.timeout)
	if err != nil {
		return classify(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(p.timeout))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: ccb\r\n\r\n")
	_, err = c.Read(make([]byte, 1))
	return classify(err)
}

// badToken tries to register with a token signed by a key the broker does not
// have.
func badToken(ctx context.Context, p *pool, src netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	cl, err := dialCommand(ctx, src, p.addr, ccb.CommandRegister, p.creds.client(p.creds.bad), p.timeout)
	if err == nil {
		_ = cl.Close()
		return "accepted"
	}
	return classify(err)
}

// idle connects and says nothing until the broker gives up on it.
func idle(ctx context.Context, p *pool, src netip.Addr) string {
	c, err := dialRaw(ctx, src, p.addr, p.timeout)
	if err != nil {
		return classify(err)
	}
	defer func() { _ = c.Close() }()
	start := time.Now()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	_, _ = c.Read(make([]byte, 1))
	if time.Since(start) < time.Second {
		return "closed at once"
	}
	return "held"
}

// flood sends a valid request for a ccbid nothing is registered under.
func flood(ctx context.Context, p *pool, src netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	return unknownRequest(ctx, p, src)
}

// unknownRequest is the outcome of a request for an unregistered ccbid from
// src: notFound if the broker served it.
func unknownRequest(ctx context.Context, p *pool, src netip.Addr) string {
	cl, err := dialCommand(ctx, src, p.addr, ccb.CommandRequest, p.creds.client(p.creds.good), p.timeout)
	if err != nil {
		return classify(err)
	}
	defer func() { _ = cl.Close() }()
	err = ccb.WriteControlAd(ctx, cl.GetStream(), ccb.NewAd(map[string]any{
		ccb.AttrCCBID: "1099511627776", ccb.AttrClaimID: "unused", ccb.AttrMyAddress: "<127.0.0.1:1>",
	}))
	if err != nil {
		return classify(err)
	}
	reply, err := ccb.ReadControlAd(ctx, cl.GetStream())
	if err != nil {
		return classify(err)
	}
	msg := ccb.AdString(reply, ccb.AttrErrorString)
	if strings.Contains(msg, "limit") {
		return "refused: " + stripNumbers(msg)
	}
	return notFound
}

// parseAttacks reads "garbage=50,badtoken=20": attempts a second by kind.
func parseAttacks(s string) (map[string]float64, error) {
	out := map[string]float64{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		kind, rate, _ := strings.Cut(f, "=")
		if attacks[kind] == nil {
			return nil, fmt.Errorf("unknown attack %q: want garbage, badtoken, idle or flood", kind)
		}
		v, err := strconv.ParseFloat(rate, 64)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("attack %q: want %s=<attempts a second>", f, kind)
		}
		out[kind] = v
	}
	return out, nil
}

// attackLoop makes rate attempts a second of one kind, in turn from hosts
// addresses, until ctx ends.
func (p *pool) attackLoop(ctx context.Context, kind string, rate float64, hosts int, out *tally) {
	defer p.wg.Done()
	t := time.NewTicker(time.Duration(float64(time.Second) / rate))
	defer t.Stop()
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		src := source(attackerNet, n%hosts)
		p.wg.Go(func() {
			if o := attacks[kind](ctx, p, src); ctx.Err() == nil {
				out.add(o, 0)
			}
		})
	}
}

// heldOpen reports whether c is still open after d.
func heldOpen(c net.Conn, d time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 1))
	return classify(err) == "timeout"
}
