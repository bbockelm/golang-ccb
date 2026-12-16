package wtcarrier

import (
	"runtime"
	"testing"

	"github.com/quic-go/quic-go"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// TestStreamCost checks streamCost, the memory counted for each stream a peer
// may open before it is authorized, against what the streams opened by one
// packet take.
func TestStreamCost(t *testing.T) {
	const conns = 8
	s := startServer(t, wscarrier.ListenConfig{})
	cfg := s.client()
	u, err := parseURL(cfg.URL)
	if err != nil {
		t.Fatal(err)
	}
	var qc []*quic.Conn
	for range conns {
		c, err := dialQUIC(testContext(t), u, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.CloseWithError(0, "") }()
		qc = append(qc, c)
	}
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapInuse + m.StackInuse
	}
	eventually(t, "every connection is accepted", func() bool {
		s.wt.mu.Lock()
		defer s.wt.mu.Unlock()
		return s.wt.sessionless == conns
	})
	before, routines := heap(), runtime.NumGoroutine()
	// The client's own streams are counted too, so this is an overestimate.
	for _, c := range qc {
		var last *quic.Stream
		for range DefaultMaxStreams {
			st, err := c.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			last = st
		}
		// Data on the last stream opens every one before it.
		if _, err := last.Write([]byte{0x41}); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the server opened the streams", func() bool {
		return runtime.NumGoroutine() >= routines+conns*DefaultMaxStreams
	})
	per := (heap() - before) / (conns * DefaultMaxStreams)
	t.Logf("%d bytes for each stream, client and server together", per)
	if per > streamCost && !raceDetector {
		t.Errorf("a stream costs %d bytes, more than the %d counted for it", per, streamCost)
	}
}
