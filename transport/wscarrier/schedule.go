package wscarrier

import (
	"math"
	"math/rand/v2"
	"sync"
	"time"
)

// RetryJitterMax caps the jitter a client adds to a broker's Retry-After.
const RetryJitterMax = 30 * time.Second

// RetryJitter is what a client adds to a broker's Retry-After of d, so that
// peers told the same time do not all return at the same instant: up to a
// tenth of d, and at most RetryJitterMax. The broker already spreads the
// times it gives, so little is needed.
func RetryJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return rand.N(min(d/10, RetryJitterMax) + 1)
}

// Schedule sets the Retry-After of refusals at one limit on places held at
// once -- pipes not yet authorized, or carrier sessions -- so that the
// refused come back at the rate places free up, rather than together.
//
// It keeps a virtual queue: each refusal is given the time at the queue's
// tail (at least MinRetryAfter from now), and the tail moves on at the rate
// the limit can admit -- its capacity over how long a place is held, on
// average, lately -- times overbook. That rate does not depend on
// how many the schedule lets back, so a pool that reconnects at once after a
// broker restart is told to come back spread over the time the broker needs
// to admit it, no slower.
type Schedule struct {
	now      func() time.Time
	capacity int

	mu   sync.Mutex
	tail time.Time // when the next refusal is told to come back
	hold float64   // seconds a place is held, averaged; 0 until measured
}

const (
	// MinRetryAfter is the least Retry-After a refusal is given.
	MinRetryAfter = time.Second
	// MaxScheduledRetryAfter caps the Retry-After a Schedule gives.
	MaxScheduledRetryAfter = 5 * time.Minute
	// defaultHold is the hold time assumed before any is measured.
	defaultHold = 5.0
	// holdWeight is the weight of each new hold time in the average.
	holdWeight = 0.02
	// minAdmitRate is the least admission rate assumed, per second: a limit
	// whose places are held a long time still spreads its refusals, one a
	// second.
	minAdmitRate = 1.0
)

// overbook is how many returns are scheduled per place expected to free up.
// A Retry-After is a minimum and most refused clients come back later than
// told -- after their own reconnect delay, when that is longer -- so a
// schedule of one return per place leaves places empty. Three per place
// admits a reconnecting pool as fast as clients that ignore Retry-After get
// in, with fewer refusals (see TestHerdReconnectsNoSlowerWithSchedule).
const overbook = 3.0

// NewSchedule returns a Schedule for a limit of capacity places, reading the
// time from now (nil means time.Now).
func NewSchedule(now func() time.Time, capacity int) *Schedule {
	if now == nil {
		now = time.Now
	}
	return &Schedule{now: now, capacity: max(capacity, 1)}
}

// Now is the schedule's clock; time.Now for a nil Schedule.
func (s *Schedule) Now() time.Time {
	if s == nil {
		return time.Now()
	}
	return s.now()
}

// Held notes that a place was held for d, from admission until it was
// authorized or closed. A nil Schedule does nothing.
func (s *Schedule) Held(d time.Duration) {
	if s == nil || d < 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hold == 0 {
		s.hold = d.Seconds()
	} else {
		s.hold += holdWeight * (d.Seconds() - s.hold)
	}
}

// Refuse notes one refusal and returns the Retry-After to send with it. A
// nil Schedule returns DefaultRetryAfter.
func (s *Schedule) Refuse() time.Duration {
	if s == nil {
		return DefaultRetryAfter
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	earliest := now.Add(MinRetryAfter)
	if s.tail.Before(earliest) {
		s.tail = earliest
	}
	if limit := now.Add(MaxScheduledRetryAfter); s.tail.After(limit) {
		s.tail = limit
	}
	d := s.tail.Sub(now)
	s.tail = s.tail.Add(time.Duration(float64(time.Second) / (s.rateLocked() * overbook)))
	return d
}

// RetryAfter is the Retry-After a refusal now would get, without counting it.
func (s *Schedule) RetryAfter() time.Duration {
	if s == nil {
		return DefaultRetryAfter
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return min(max(s.tail.Sub(s.now()), MinRetryAfter), MaxScheduledRetryAfter)
}

// rateLocked is the rate the limit can admit, per second.
func (s *Schedule) rateLocked() float64 {
	hold := s.hold
	if hold <= 0 {
		hold = defaultHold
	}
	return math.Max(float64(s.capacity)/hold, minAdmitRate)
}
