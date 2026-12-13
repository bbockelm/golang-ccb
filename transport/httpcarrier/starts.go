package httpcarrier

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// startShare is the part of the used-ID set one source may fill. Its
// session starts are a token bucket of usedLimit/startShare tokens that
// refills over sessionIDLifetime, so in any sessionIDLifetime one source
// starts at most twice that: with startShare 16, an eighth of the set, and
// no fewer than eight sources together can fill it. The bucket holds at
// least four times the HTTPS session limit (usedIDLimit is at least 64 per
// session), so one source can still start every session the limit allows
// at once.
const startShare = 16

// sourceStarts limits how often each source starts sessions. It is not safe
// for concurrent use; the Server's mutex guards it.
type sourceStarts struct {
	burst float64
	rate  float64 // tokens a second
	m     map[string]*startBucket
}

type startBucket struct {
	tokens float64
	at     time.Time
}

func newSourceStarts(usedLimit int) *sourceStarts {
	burst := float64(max(1, usedLimit/startShare))
	return &sourceStarts{burst: burst, rate: burst / sessionIDLifetime.Seconds(), m: map[string]*startBucket{}}
}

// level is src's tokens at now.
func (s *sourceStarts) level(src string, now time.Time) float64 {
	b := s.m[src]
	if b == nil {
		return s.burst
	}
	return min(s.burst, b.tokens+max(0, now.Sub(b.at).Seconds())*s.rate)
}

// room reports whether src may start a session at now.
func (s *sourceStarts) room(src string, now time.Time) bool { return s.level(src, now) >= 1 }

// take spends a token of src's for a session started at now.
func (s *sourceStarts) take(src string, now time.Time) {
	lv := s.level(src, now)
	b := s.m[src]
	if b == nil {
		b = &startBucket{}
		s.m[src] = b
	}
	b.tokens, b.at = lv-1, now
}

// sweep forgets the sources whose buckets have refilled: a full bucket is
// the same as none. Every source it keeps started a session within the last
// sessionIDLifetime, and holds an ID in the used set.
func (s *sourceStarts) sweep(now time.Time) {
	for src := range s.m {
		if s.level(src, now) >= s.burst {
			delete(s.m, src)
		}
	}
}

// startSource is who a session start counts against: the request's address,
// or for IPv6 its /64, which usually belongs to one host or one site.
func startSource(r *http.Request) string {
	src := wscarrier.SourceOf(r)
	a, err := netip.ParseAddr(src)
	if err != nil {
		return src
	}
	a = a.Unmap()
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return a.String()
}
