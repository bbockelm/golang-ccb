package ccbserver

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"
	"github.com/htcondor/cedar/client"
)

// line returns the first record logged with msg, with its attributes, or "".
func (l *logCatcher) line(msg string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, m := range l.msgs {
		if m == msg {
			return l.lines[i]
		}
	}
	return ""
}

// TestRegistrationLogLines: the broker logs where a target registered from,
// and where from and why its connection ended.
func TestRegistrationLogLines(t *testing.T) {
	const deregistered = "target deregistered"
	for _, tc := range []struct {
		name   string
		idle   time.Duration
		end    func(t *testing.T, conn net.Conn, reclaim, stop func())
		msg    string
		reason string
	}{
		{name: "closed", msg: deregistered, reason: "closed by the other end",
			end: func(_ *testing.T, conn net.Conn, _, _ func()) { _ = conn.Close() }},
		{name: "reset", msg: deregistered, reason: "connection reset",
			end: func(t *testing.T, conn net.Conn, _, _ func()) {
				if err := conn.(*net.TCPConn).SetLinger(0); err != nil {
					t.Fatal(err)
				}
				_ = conn.Close()
			}},
		{name: "idle", idle: 200 * time.Millisecond, msg: deregistered, reason: "idle past TargetIdleTimeout",
			end: func(*testing.T, net.Conn, func(), func()) {}},
		{name: "replaced", msg: "target's previous connection closed", reason: "closed by the broker",
			end: func(_ *testing.T, _ net.Conn, reclaim, _ func()) { reclaim() }},
		{name: "stopping", msg: deregistered, reason: "broker stopping",
			end: func(_ *testing.T, _ net.Conn, _, stop func()) { stop() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := ln.Addr().String()
			logs := &logCatcher{}
			srv, err := New(Config{PublicAddress: addr, Security: plaintextSec(), TargetIdleTimeout: tc.idle, Logger: slog.New(logs)})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _ = srv.Serve(ctx, ln) }()

			rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer rcancel()
			sec := plaintextSec()
			sec.Command = ccb.CommandRegister
			cl, err := client.ConnectAndAuthenticate(rctx, addr, sec)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cl.Close() }()
			if err := ccb.WriteControlAd(rctx, cl.GetStream(), ccb.NewAd(map[string]any{
				ccb.AttrCommand: ccb.CommandRegister, ccb.AttrName: "r",
			})); err != nil {
				t.Fatal(err)
			}
			reply, err := ccb.ReadControlAd(rctx, cl.GetStream())
			if err != nil {
				t.Fatal(err)
			}
			conn := cl.GetStream().GetConnection()
			remote := "remote=" + conn.LocalAddr().String()
			waitFor(t, "the registration line", func() bool { return logs.saw("target registered") })
			if got := logs.line("target registered"); !strings.Contains(got, remote) {
				t.Errorf("registered line %q lacks %q", got, remote)
			}

			tc.end(t, conn, func() {
				rawRegister(t, addr, nil, map[string]any{
					ccb.AttrName: "r", ccb.AttrCCBID: ccb.AdString(reply, ccb.AttrCCBID), ccb.AttrClaimID: ccb.AdString(reply, ccb.AttrClaimID),
				})
			}, cancel)
			waitFor(t, "the line for the connection's end", func() bool { return logs.saw(tc.msg) })
			got := logs.line(tc.msg)
			for _, want := range []string{remote + " ", "connected_for=", "reason=" + tc.reason} {
				if !strings.Contains(got, want) {
					t.Errorf("line %q lacks %q", got, want)
				}
			}
		})
	}
}

// A connection TCP gave up on is also a net.Error timeout, as a read deadline
// is, but not the idle limit's doing.
func TestDropReasonTimeouts(t *testing.T) {
	ctx := context.Background()
	lost := fmt.Errorf("reading: %w", &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ETIMEDOUT)})
	if got := dropReason(ctx, lost); got != "connection timed out" {
		t.Errorf("ETIMEDOUT: %q", got)
	}
	if got := dropReason(ctx, fmt.Errorf("reading: %w", os.ErrDeadlineExceeded)); got != "idle past TargetIdleTimeout" {
		t.Errorf("deadline: %q", got)
	}
}
