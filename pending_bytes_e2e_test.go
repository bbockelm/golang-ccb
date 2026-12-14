package ccbserver

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/htcondor/cedar/ccb"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// An inside broker registering over a carrier that takes no token holds a
// few tens of KiB at most before its pipe is authorized, and nothing after:
// the defaults (DefaultMaxPendingBytes and the rest) are sized from this.
func TestInsideBrokerPipeHoldsLittleBeforeAuthorization(t *testing.T) {
	for _, scheme := range []string{"ws", "https"} {
		t.Run(scheme, func(t *testing.T) {
			outside, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), nil)
			url := wsURL
			if scheme == "https" {
				url = pollURL(wsURL)
			}
			_, inside, rec, stop := startInsideWSSCCBConfig(t, Config{
				Security:               claimSec(),
				RequestTimeout:         10 * time.Second,
				CarrierUnauthenticated: true,
				Upstream: &UpstreamConfig{
					BrokerAddr:        url,
					Security:          claimSec(),
					HeartbeatInterval: 30 * time.Second,
				},
			})
			defer stop()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := inside.WaitTunnelReady(ctx); err != nil {
				rec.dump(t, "inside")
				t.Fatalf("the inside broker never registered: %v", err)
			}
			waitStat(t, outside, "CCBPendingBytes", 0)
			peak := adInt(t, statsAd(outside), "CCBPendingBytesPeak")
			t.Logf("%s carrier: an inside broker's pipe held at most %d bytes before it was authorized", scheme, peak)
			if peak <= 0 || peak > 128<<10 {
				t.Fatalf("an inside broker's pipe held up to %d bytes before authorization, want some, and under 128 KiB", peak)
			}
		})
	}
}

// upgrade asks url for a WebSocket upgrade and returns the response's status
// and Retry-After.
func upgrade(t *testing.T, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, strings.Replace(url, "ws://", "http://", 1), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Retry-After")
}

// Near its broker-wide budget the broker refuses new carrier pipes, with 503
// and a Retry-After and scoring nothing, from a source holding more than its
// fair share, and admits a source holding nothing; from half of the budget,
// a source holding its fair share or less is excused handshakes cut off
// part-way. With the bytes returned it admits again.
func TestCarrierRefusedNearPendingBytesBudget(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Total.MaxPendingBytes = 8 << 20
	srv, wsURL := startAdmissionBroker(t, l, nil)
	lm := srv.limits
	excused := func(ip string) bool {
		lm.rep.mu.Lock()
		f := lm.rep.saturated
		lm.rep.mu.Unlock()
		return f(ep(ip))
	}
	held := lm.newByteAccount(ep("127.0.0.1"), "")
	if err := held.Reserve(4 << 20); err != nil {
		t.Fatal(err)
	}
	if !excused("127.0.0.1") {
		t.Fatal("a source holding its fair share of a half-full budget is not excused")
	}
	if excused("198.51.100.9") {
		t.Fatal("a source holding nothing is excused")
	}
	if code, _ := upgrade(t, wsURL); code == http.StatusServiceUnavailable {
		t.Fatal("refused at half the budget")
	}
	if err := held.Reserve(3 << 20); err != nil { // 7 MiB: seven eighths
		t.Fatal(err)
	}
	if excused("127.0.0.1") {
		t.Fatal("a source over its fair share is excused")
	}
	if code, ra := upgrade(t, wsURL); code != http.StatusServiceUnavailable || ra == "" {
		t.Fatalf("near the budget an upgrade from a source over its share got %d Retry-After %q, want 503 with one", code, ra)
	}
	if lv := repLevel(lm, "127.0.0.1", trackProbe); lv != 0 {
		t.Fatalf("the refusal scored %v", lv)
	}
	if _, err := lm.admitConn(connFrom("127.0.0.1")); err == nil {
		t.Fatal("a TCP connection from a source over its share was admitted near the budget")
	}
	if r, err := lm.admitConn(connFrom("198.51.100.9")); err != nil {
		t.Fatalf("a TCP connection from a source holding nothing was refused: %v", err)
	} else {
		r()
	}
	held.close()
	if code, _ := upgrade(t, wsURL); code == http.StatusServiceUnavailable {
		t.Fatal("refused after the bytes were returned")
	}
}

// A pending CEDAR connection's frame buffers count against its source's
// pending bytes while it is pending, and stop counting when it reaches its
// handler or closes.
func TestPendingCEDARConnectionBuffersCount(t *testing.T) {
	srv, _ := startAdmissionBroker(t, lockoutLimits(BanEnforce), nil)
	lm := srv.limits
	held := func() int64 { return bytesHeld(lm, scopeSource, defaultClassName, "127.0.0.1") }
	dial := func() net.Conn {
		c, err := net.Dial("tcp", srv.cfg.PublicAddress)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}

	// A registration: its handshake is counted while it is pending, and
	// returned once it reaches the handler, which waits for its ad.
	handshake(t, dial(), ccb.CommandRegister)
	waitUntil(t, "the registration's buffers to be returned at its handler", func() bool { return held() == 0 })
	if peak := adInt(t, statsAd(srv), "CCBPendingBytesPeak"); peak <= 0 {
		t.Fatalf("a CEDAR handshake's buffers were never counted (peak %d)", peak)
	}

	// Part of a large first message: what arrived is counted until the
	// connection closes.
	partial := dial()
	frame := make([]byte, 5+64<<10)
	binary.BigEndian.PutUint32(frame[1:5], 128<<10)
	if _, err := partial.Write(frame); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the partial message to be counted", func() bool { return held() >= 64<<10 })
	_ = partial.Close()
	waitUntil(t, "the closed connection's buffers to be returned", func() bool { return held() == 0 })
}

// A first message over cedar's pending-phase limit closes the connection
// and scores its source message_too_large.
func TestOversizedCEDARMessageScores(t *testing.T) {
	srv, _ := startAdmissionBroker(t, lockoutLimits(BanEnforce), nil)
	c, err := net.Dial("tcp", srv.cfg.PublicAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	frame := make([]byte, 5)
	binary.BigEndian.PutUint32(frame[1:5], 1<<20)
	if _, err := c.Write(frame); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the oversized message to be scored", func() bool {
		return repReasons(srv.limits, "127.0.0.1", trackProbe)[reasonMessageTooLarge] == 1
	})
}

// The HTTPS carrier starts a session small for a source over its fair share
// of a tight budget, and not for one holding nothing.
func TestHTTPSCarrierConstrainsBySource(t *testing.T) {
	l := lockoutLimits(BanEnforce)
	l.Total.MaxPendingBytes = 8 << 20
	srv, _ := startAdmissionBroker(t, l, nil)
	tight := srv.httpCarrierConfig(wscarrier.Admission{}).Tight
	if tight == nil || tight("127.0.0.1:1") {
		t.Fatal("constrained with nothing held")
	}
	mustReserve(t, srv.limits.newByteAccount(ep("127.0.0.1"), ""), 7<<20)
	if !tight("127.0.0.1:1") {
		t.Fatal("a source over its fair share of a tight budget is not constrained")
	}
	if tight("198.51.100.9:1") {
		t.Fatal("a source holding nothing is constrained")
	}
}

// What a stream over an authorized pipe sends is judged by the stream's own
// connection, which cedar puts in the event's context: it counts toward its
// class, not against the address the pipe came from.
func TestEventsAreJudgedByTheirConnection(t *testing.T) {
	srv, wsURL := startAdmissionBroker(t, lockoutLimits(BanEnforce), nil)
	md := authorizedPipe(t, wsURL)
	sendGarbage(t, md)
	waitUntil(t, "the garbage to count toward its class", func() bool {
		srv.limits.rep.mu.Lock()
		defer srv.limits.rep.mu.Unlock()
		cs := srv.limits.rep.classScores[defaultClassName]
		return cs != nil && cs[trackProbe] >= 5
	})
	if r := repReasons(srv.limits, "127.0.0.1", trackProbe); r[reasonNonCEDAR] != 0 {
		t.Fatalf("garbage over an authorized pipe was scored against the pipe's address: %v", r)
	}
}
