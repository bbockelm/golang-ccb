package ccbserver

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// jobCarrierBrokers is a broker on the jobs' host whose next hop, the exit, is
// at the far end of a carrier, and a listener that jobs may connect to.
func jobCarrierBrokers(t *testing.T, own bool) (local *Server, ln net.Listener) {
	t.Helper()
	host := nonLoopbackIPv4(t)
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	allow, err := ParseJobNetworks(host)
	if err != nil {
		t.Fatal(err)
	}
	carrierAddr := "tcp://" + freeTCPAddr(t)
	start := func(cfg Config) *Server {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		cfg.PublicAddress, cfg.Security, cfg.Logger = l.Addr().String(), plaintextSec(), testLogger(t)
		cfg.RequestTimeout, cfg.OutboundProxy = 5*time.Second, true
		srv, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = srv.Serve(ctx, l) }()
		t.Cleanup(func() { cancel(); <-done })
		return srv
	}
	start(Config{CarrierListen: carrierAddr, VPNExit: true, VPNAuthorizer: anySender, VPNTargetAllowlist: allow})
	local = start(Config{OutboundNextHop: carrierAddr, OutboundNextHopSecurity: plaintextSec(), VPNOwnCarrier: own})
	t.Cleanup(func() { _ = ln.Close() })
	eventually(t, "the exit's carrier", func() bool {
		_, err := local.carrier.session(t.Context())
		return err == nil
	})
	return local, ln
}

// carried is a job's flow through local to ln, with both its ends.
func carried(t *testing.T, local *Server, ln net.Listener) (job, server net.Conn) {
	t.Helper()
	near, far := endConns(64 << 10)
	ended := make(chan error, 1)
	go func() {
		ended <- local.JobNetwork().Relay(t.Context(), JobFlow{Network: "tcp", Dst: netip.MustParseAddrPort(ln.Addr().String())},
			func() (net.Conn, error) { return far, nil })
	}()
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	select {
	case server = <-accepted:
	case err := <-ended:
		t.Fatalf("the flow was not opened: %v", err)
	}
	t.Cleanup(func() { near.Reset(); _ = server.Close() })
	send(t, near, "question")
	wantRead(t, "the server", server, "question")
	send(t, server, "answer")
	wantRead(t, "the job", near, "answer")
	return near, server
}

// The carrier that jobs' flows take, and what becomes of them and of others
// when one ends.
func TestJobCarrier(t *testing.T) {
	for _, own := range []bool{false, true} {
		local, ln := jobCarrierBrokers(t, own)
		// The carrier of everything else.
		md, err := local.carrier.session(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		job, _ := carried(t, local, ln)
		if shared := md.NumStreams() > 0; shared == own {
			t.Errorf("a carrier of their own is %v, and jobs use the shared one: %v", own, shared)
		}
		_ = md.Close()
		if own {
			again, _ := carried(t, local, ln)
			send(t, again, "still here")
			continue
		}
		if _, err := io.Copy(io.Discard, job); err == nil {
			t.Error("the carrier ended, and the job's connection ended cleanly")
		}
		carried(t, local, ln) // over a new carrier
	}
}

// A carrier that ends in the middle of a transfer resets the flow at both
// ends, whichever way the bytes go.
func TestCarrierEndsMidTransfer(t *testing.T) {
	local, ln := jobCarrierBrokers(t, false)
	for _, download := range []bool{true, false} {
		job, server := carried(t, local, ln)
		from, to := server, job
		if !download {
			from, to = job, server
		}
		stopped := make(chan error, 1)
		go func() {
			for b := make([]byte, 32<<10); ; {
				if _, err := from.Write(b); err != nil {
					stopped <- err
					return
				}
			}
		}()
		if _, err := io.CopyN(io.Discard, to, 4<<20); err != nil {
			t.Fatal(err)
		}
		md, err := local.carrier.session(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_ = md.Close()
		if _, err := io.Copy(io.Discard, to); err == nil || errors.Is(err, io.EOF) {
			t.Errorf("download %v: the receiver saw a clean end (%v)", download, err)
		}
		if err := <-stopped; err == nil {
			t.Errorf("download %v: the sender's write did not fail", download)
		}
	}
}

func TestJobCarrierSchemes(t *testing.T) {
	for hop, own := range map[string]bool{
		"wss://ccb.example.org/ccb/tunnel": true,
		"https://ccb.example.org/x":        true,
		"tcp://192.0.2.1:9700":             true,
		"cmd:relay":                        false,
		"fs:/shared/ccb":                   false,
	} {
		ref, ok := parseCarrierRef(hop)
		if !ok {
			t.Fatalf("%s is not a carrier", hop)
		}
		for _, on := range []bool{true, false} {
			s := &Server{cfg: Config{VPNOwnCarrier: on}, log: testLogger(t)}
			c, err := s.jobCarrier(ref)
			if err != nil || (c != nil) != (on && own) {
				t.Errorf("%s, with the knob %v: a second carrier is %v, %v", hop, on, c != nil, err)
			}
		}
	}
}
