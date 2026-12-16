package wtcarrier

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// TestHealthSchedule drives the client's decisions through time by hand.
func TestHealthSchedule(t *testing.T) {
	cfg := healthConfig{interval: 20 * time.Second, wait: 2 * time.Second, tries: 3, stall: 3 * time.Second}
	start := time.Unix(1000, 0)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	type step struct {
		s              int
		sent, received uint64
		answer         bool
		ask, failed    bool
	}
	for name, steps := range map[string][]step{
		"answered": {
			{s: 1, sent: 1, received: 1},
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 3, answer: true},
			{s: 22, sent: 2, received: 2},
			{s: 23, sent: 2, received: 2, ask: true},
		},
		"full-size packets lost": {
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 3, sent: 5, received: 5},
			{s: 4, sent: 6, received: 6, ask: true},
			{s: 6, sent: 7, received: 7, ask: true},
			{s: 8, sent: 8, received: 8, failed: true},
		},
		"one lost": {
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 4, sent: 2, received: 2, ask: true},
			{s: 5, answer: true},
			{s: 24, sent: 3, received: 3},
			{s: 25, sent: 3, received: 3, ask: true},
			{s: 27, sent: 4, received: 4, ask: true},
			{s: 29, sent: 4, received: 4, ask: true},
			{s: 31, sent: 4, received: 4, failed: true},
		},
		"asked early while sending into silence": {
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 3, answer: true},
			{s: 4, sent: 2, received: 2},
			{s: 6, sent: 9, received: 2},
			{s: 7, sent: 9, received: 2, ask: true},
		},
		"not asked early while quiet": {
			{s: 2, sent: 1, received: 1, ask: true},
			{s: 3, answer: true},
			{s: 4, sent: 2, received: 2},
			{s: 12, sent: 2, received: 2},
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHealth(cfg, start)
			for _, st := range steps {
				if st.answer {
					h.answered(at(st.s))
					continue
				}
				ask, failed := h.tick(at(st.s), st.sent, st.received)
				if ask != st.ask || failed != st.failed {
					t.Fatalf("at %d s: ask %v, failed %v; want %v, %v", st.s, ask, failed, st.ask, st.failed)
				}
			}
		})
	}
}

func fastHealth() *healthConfig {
	return &healthConfig{interval: 100 * time.Millisecond, wait: 100 * time.Millisecond, tries: 5, stall: time.Second}
}

// TestPathHealth breaks the path of a session in use.
func TestPathHealth(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(*proxytest.UDPRelay)
		want   string
	}{
		{"large packets dropped", func(r *proxytest.UDPRelay) { r.DropOver(1000) }, "drops full-size packets"},
		{"everything dropped", func(r *proxytest.UDPRelay) { r.Block() }, "nothing arrives"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := startServer(t, wscarrier.ListenConfig{})
			relay := proxytest.NewUDPRelay(t, s.wt.Addr().String())
			cfg := s.client()
			cfg.URL = "wts://" + relay.Addr() + wscarrier.DefaultPath
			cfg.Keepalive = 50 * time.Millisecond
			cfg.health = fastHealth()
			client := mustDial(t, cfg)
			server := s.accept(t)
			a, err := client.OpenStream(testContext(t))
			if err != nil {
				t.Fatal(err)
			}
			b, err := server.AcceptStream(testContext(t))
			if err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = io.Copy(b, b) }()
			if _, err := io.WriteString(a, "x"); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(a, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			if client.PathFailed() != nil {
				t.Fatalf("failed before it was broken: %v", client.PathFailed())
			}
			tc.damage(relay)
			waitDone(t, "the client's giving up", client.Done())
			if err := client.PathFailed(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("reason %v, want %q", err, tc.want)
			}
		})
	}
}

// TestPathHealthy: a path that works is not given up, idle or busy.
func TestPathHealthy(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{})
	cfg := s.client()
	cfg.health = fastHealth()
	cfg.health.interval, cfg.health.wait = 20*time.Millisecond, 500*time.Millisecond
	client := mustDial(t, cfg)
	server := s.accept(t)
	before := server.conn.ConnectionStats().BytesReceived
	eventually(t, "ten full-size probes", func() bool {
		return server.conn.ConnectionStats().BytesReceived-before > 10*1200
	})
	if client.PathFailed() != nil || client.sess.Context().Err() != nil {
		t.Errorf("given up: %v", client.PathFailed())
	}
}

// TestBrokerRestart: a client of a broker that went without a word, and was
// started again with the same certificate and address, is told so at once, and
// does not take it for a broken path.
func TestBrokerRestart(t *testing.T) {
	s := startServer(t, wscarrier.ListenConfig{})
	client := mustDial(t, s.client())
	s.accept(t)
	addr := s.wt.Addr().(*net.UDPAddr)
	_ = s.wt.cfg.Conn.Close() // nothing more is sent
	sock, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Serve(ServeConfig{Conn: sock, TLS: s.wt.cfg.TLS, Admission: s.wt.cfg.Admission})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if st, err := client.OpenStream(testContext(t)); err == nil {
		_, _ = st.Write([]byte("anyone?"))
	}
	waitDone(t, "the old connection's end", client.Done())
	if err := client.PathFailed(); err != nil {
		t.Errorf("taken for a broken path: %v", err)
	}
	mustDial(t, s.client())
}
