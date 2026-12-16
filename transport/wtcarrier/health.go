package wtcarrier

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/webtransport-go"
	"golang.org/x/time/rate"
)

// A path can stop carrying a QUIC connection in ways the connection does not
// notice, or is slow to: a firewall forgets or forbids the flow, or the path
// changes to one that drops packets over some size, which QUIC looked for once
// when the connection began. So the client asks, with a datagram that fills a
// packet, and the server answers with one that does.
//
// A probe is a type, a sequence number, and zeros up to the largest datagram
// that fits a packet now.
const (
	probeAsk    = 1
	probeAnswer = 2
	probeLen    = 1 + 8
)

// healthConfig is when a client asks.
type healthConfig struct {
	interval time.Duration // while answers come
	wait     time.Duration // for an answer, before asking again
	tries    int           // unanswered in a row before the path is given up
	// stall is how long a client that is sending may hear nothing before it
	// asks at once.
	stall time.Duration
}

func defaultHealth(keepalive time.Duration) healthConfig {
	return healthConfig{interval: keepalive, wait: 2 * time.Second, tries: 6, stall: 3 * time.Second}
}

// sendFull sends a probe that fills a packet.
func sendFull(sess *webtransport.Session, kind byte, seq uint64) error {
	size := 1500
	for range 4 {
		b := make([]byte, size)
		b[0] = kind
		binary.BigEndian.PutUint64(b[1:], seq)
		err := sess.SendDatagram(b)
		var big *quic.DatagramTooLargeError
		if !errors.As(err, &big) {
			return err
		}
		// The limit counts the session's number, which precedes the payload.
		next := int(big.MaxDatagramPayloadSize) - 1
		if next >= size {
			next = size - 1
		}
		if size = next; size < probeLen {
			return err
		}
	}
	return errors.New("wtcarrier: no datagram fits a packet")
}

func parseProbe(b []byte) (kind byte, seq uint64, ok bool) {
	if len(b) < probeLen {
		return 0, 0, false
	}
	return b[0], binary.BigEndian.Uint64(b[1:]), true
}

// answerProbes is the server's side. It answers no more often than a client
// asks, so that a peer gets no more from it than that.
func (p *Pipe) answerProbes() {
	lim := rate.NewLimiter(rate.Limit(4), 8)
	for {
		b, err := p.sess.ReceiveDatagram(p.sess.Context())
		if err != nil {
			return
		}
		kind, seq, ok := parseProbe(b)
		if !ok || kind != probeAsk || !lim.Allow() {
			continue
		}
		if sendFull(p.sess, probeAnswer, seq) != nil && p.sess.Context().Err() != nil {
			return
		}
	}
}

// health is the client's side: it decides when to ask, and when the path has
// failed. It has no clock of its own.
type health struct {
	cfg healthConfig

	next       time.Time // when to ask
	unanswered int

	lastHeard time.Time // when a packet last arrived, and the counters then
	received  uint64
	sent      uint64
}

func newHealth(cfg healthConfig, now time.Time) *health {
	// The first question comes soon: it is the first time anything but the
	// handshake has had to cross the path at full size.
	return &health{cfg: cfg, next: now.Add(cfg.wait), lastHeard: now}
}

// answered notes an answer.
func (h *health) answered(now time.Time) {
	h.unanswered = 0
	h.next = now.Add(h.cfg.interval)
}

// tick takes the connection's packet counters and says what to do: ask, or
// give the path up, or neither.
func (h *health) tick(now time.Time, sent, received uint64) (ask, failed bool) {
	if received != h.received {
		h.received, h.sent, h.lastHeard = received, sent, now
	}
	if h.unanswered == 0 && sent != h.sent && now.Sub(h.lastHeard) >= h.cfg.stall && now.Before(h.next) {
		h.next = now
	}
	if now.Before(h.next) {
		return false, false
	}
	if h.unanswered >= h.cfg.tries {
		return false, true
	}
	h.unanswered++
	h.next = now.Add(h.cfg.wait)
	return true, false
}

// silent reports whether nothing at all has arrived lately, as against only
// full-size packets being lost.
func (h *health) silent(now time.Time) bool {
	return now.Sub(h.lastHeard) >= h.cfg.wait*time.Duration(h.cfg.tries)/2
}

// watchPath asks until the session ends or the path fails.
func (p *Pipe) watchPath(cfg healthConfig) {
	answers := make(chan struct{}, 1)
	go func() {
		for {
			b, err := p.sess.ReceiveDatagram(p.sess.Context())
			if err != nil {
				return
			}
			if kind, _, ok := parseProbe(b); ok && kind == probeAnswer {
				select {
				case answers <- struct{}{}:
				default:
				}
			}
		}
	}()
	h := newHealth(cfg, time.Now())
	tick := time.NewTicker(min(cfg.wait, cfg.stall, time.Second))
	defer tick.Stop()
	var seq uint64
	for {
		select {
		case <-p.sess.Context().Done():
			return
		case <-answers:
			h.answered(time.Now())
		case now := <-tick.C:
			st := p.conn.ConnectionStats()
			ask, failed := h.tick(now, st.PacketsSent, st.PacketsReceived)
			if failed {
				why := fmt.Sprintf("the path drops full-size packets (%d probes unanswered, while smaller packets arrive)", cfg.tries)
				if h.silent(now) {
					why = fmt.Sprintf("nothing arrives from the broker any more (%d probes unanswered)", cfg.tries)
				}
				p.fail(why)
				return
			}
			if ask {
				seq++
				if err := sendFull(p.sess, probeAsk, seq); err != nil && p.sess.Context().Err() != nil {
					return
				}
			}
		}
	}
}

// fail gives the path up: the session closes, and PathFailed says why.
func (p *Pipe) fail(why string) {
	p.broken.CompareAndSwap(nil, &pathError{reason: why})
	p.closeWith(codeBrokenPath, why)
}
