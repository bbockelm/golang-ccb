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
// once, so that the refused come back at the rate places free up, rather
// than together.
//
// It keeps a virtual queue: each refusal is given the time at the queue's
// tail (at least MinRetryAfter from now, at most the schedule's cap), and the
// tail moves on at the rate the limit can admit, times overbook. That rate is
// estimated one of two ways. For a limit whose places are held briefly and
// all let go -- pipes not yet authorized, which are authorized or closed
// within a minute -- it is the capacity over how long a place is held, on
// average (NewSchedule). For one whose places may be held for days --
// carrier sessions -- an average of the holds that ended would leave out the
// long ones, so it is the rate places have lately been let go
// (NewReleaseSchedule). Neither depends on how many the schedule lets back.
type Schedule struct {
	now        func() time.Time
	byReleases bool

	mu       sync.Mutex
	capacity int
	maxWait  time.Duration
	tail     time.Time // when the next refusal is told to come back
	hold     float64   // seconds a place is held, averaged
	samples  int       // holds averaged into hold
	released float64   // places let go, each decaying with releaseWindow
	at       time.Time // when released was last decayed
}

const (
	// MinRetryAfter is the least Retry-After a refusal is given.
	MinRetryAfter = time.Second
	// MaxScheduledRetryAfter caps the Retry-After a Schedule gives.
	// Refusals of peers that do not honour Retry-After move the tail too,
	// and a peer that does cannot come back sooner than its own reconnect
	// delay; past about the first such delay (cedar's is random under 15 s)
	// a longer wait only makes it later. Ten seconds keeps those that honour
	// it from coming in later than those that do not, however the others
	// push the schedule (see TestHerdReconnectsNoSlowerWithSchedule).
	MaxScheduledRetryAfter = 10 * time.Second
	// defaultHold is the hold time assumed before any is measured.
	defaultHold = 5.0
	// holdWeight is the weight of each new hold time in the average.
	holdWeight = 0.02
	// releaseWindow is the time constant over which releases are counted.
	releaseWindow = time.Minute
	// minAdmitRate is the least admission rate assumed, per second.
	minAdmitRate = 1.0
)

// overbook is how many returns are scheduled per place expected to free up.
// A Retry-After is a minimum and most refused clients come back later than
// told -- after their own reconnect delay, when that is longer -- so a
// schedule of one return per place leaves places empty. Three per place
// admits a reconnecting pool as fast as clients that ignore Retry-After get
// in, with fewer refusals (see TestHerdReconnectsNoSlowerWithSchedule).
const overbook = 3.0

// NewSchedule returns a Schedule for a limit of capacity places held
// briefly, its rate estimated from how long they are held. now nil means
// time.Now.
func NewSchedule(now func() time.Time, capacity int) *Schedule {
	if now == nil {
		now = time.Now
	}
	return &Schedule{now: now, capacity: max(capacity, 1), maxWait: MaxScheduledRetryAfter}
}

// NewReleaseSchedule returns a Schedule for a limit whose places may be held
// a long time, its rate estimated from how often they are let go.
func NewReleaseSchedule(now func() time.Time, capacity int) *Schedule {
	s := NewSchedule(now, capacity)
	s.byReleases = true
	return s
}

// Now is the schedule's clock; time.Now for a nil Schedule.
func (s *Schedule) Now() time.Time {
	if s == nil {
		return time.Now()
	}
	return s.now()
}

// SetCapacity changes the number of places, after a reconfiguration.
func (s *Schedule) SetCapacity(n int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capacity = max(n, 1)
}

// Held notes that a place was let go after being held for d. A nil Schedule
// does nothing.
func (s *Schedule) Held(d time.Duration) {
	if s == nil || d < 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.decayLocked(s.now())
	s.released++
	s.samples++
	if s.samples == 1 {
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
	s.decayLocked(now)
	earliest := now.Add(MinRetryAfter)
	if s.tail.Before(earliest) {
		s.tail = earliest
	}
	if limit := now.Add(s.maxWait); s.tail.After(limit) {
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
	return min(max(s.tail.Sub(s.now()), MinRetryAfter), s.maxWait)
}

// rateLocked is the rate the limit can admit, per second.
func (s *Schedule) rateLocked() float64 {
	if s.byReleases {
		return math.Max(s.released/releaseWindow.Seconds(), minAdmitRate)
	}
	hold := s.hold
	if s.samples == 0 {
		hold = defaultHold
	}
	if hold <= 0 {
		return math.Inf(1) // places let go at once: no spacing
	}
	return math.Max(float64(s.capacity)/hold, minAdmitRate)
}

func (s *Schedule) decayLocked(now time.Time) {
	if !s.at.IsZero() && now.After(s.at) {
		s.released *= math.Exp(-float64(now.Sub(s.at)) / float64(releaseWindow))
	}
	s.at = now
}

// SourceSchedules keeps a Schedule for each source refused lately at one of
// its own caps, so one source's refusals set only its own Retry-After. It
// holds at most a bounded number; a source beyond them is told
// DefaultRetryAfter. Sources whose refusals are all behind them are
// forgotten, at most once a second, so a refusal never scans the table more
// often than that.
type SourceSchedules struct {
	now func() time.Time
	max int

	mu    sync.Mutex
	m     map[string]*Schedule
	swept time.Time
}

// NewSourceSchedules returns a SourceSchedules holding at most limit
// sources. now nil means time.Now.
func NewSourceSchedules(now func() time.Time, limit int) *SourceSchedules {
	if now == nil {
		now = time.Now
	}
	return &SourceSchedules{now: now, max: max(limit, 1), m: map[string]*Schedule{}}
}

// Refuse returns the Retry-After for a refusal of source at a cap of
// capacity places, on the source's own schedule.
func (s *SourceSchedules) Refuse(source string, capacity int) time.Duration {
	if s == nil {
		return DefaultRetryAfter
	}
	s.mu.Lock()
	sch := s.m[source]
	if sch == nil {
		if now := s.now(); len(s.m) >= s.max && now.Sub(s.swept) >= time.Second {
			s.swept = now
			for k, v := range s.m {
				if v.RetryAfter() <= MinRetryAfter {
					delete(s.m, k)
				}
			}
		}
		if len(s.m) < s.max {
			sch = NewSchedule(s.now, capacity)
			s.m[source] = sch
		}
	}
	s.mu.Unlock()
	if sch == nil {
		return DefaultRetryAfter
	}
	sch.SetCapacity(capacity)
	return sch.Refuse()
}

// Held notes that a place of source's was held for d, if the source is
// being scheduled.
func (s *SourceSchedules) Held(source string, d time.Duration) {
	if s == nil {
		return
	}
	s.mu.Lock()
	sch := s.m[source]
	s.mu.Unlock()
	sch.Held(d)
}

// Len is how many sources are being scheduled.
func (s *SourceSchedules) Len() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}
