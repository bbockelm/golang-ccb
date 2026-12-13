package wscarrier

import (
	"math"
	"sync"
	"time"
)

// Pressure turns the recent rate of refusals for capacity -- a full session
// limit, a full cap on pipes not yet authorized -- into the Retry-After sent
// with each: one second while refusals are rare, one more second for every
// PressureStep refusals a second over the last PressureWindow, up to
// MaxPressureRetryAfter. When a whole pool reconnects at once, after a broker
// restart say, the later refusals tell their peers to wait longer, which
// spreads the pool's retries out.
type Pressure struct {
	now func() time.Time

	mu    sync.Mutex
	level float64 // refusals, each decaying with time constant PressureWindow
	at    time.Time
}

const (
	// PressureWindow is the time constant over which refusals are counted.
	PressureWindow = 10 * time.Second
	// PressureStep is the refusals a second that add one second to the
	// Retry-After.
	PressureStep = 5
	// MaxPressureRetryAfter caps the Retry-After Pressure gives.
	MaxPressureRetryAfter = time.Minute
)

// NewPressure returns a Pressure reading the time from now; nil means
// time.Now.
func NewPressure(now func() time.Time) *Pressure {
	if now == nil {
		now = time.Now
	}
	return &Pressure{now: now}
}

// Refuse notes one refusal for capacity and returns the Retry-After to send
// with it. A nil Pressure returns DefaultRetryAfter.
func (p *Pressure) Refuse() time.Duration {
	if p == nil {
		return DefaultRetryAfter
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.decayLocked()
	p.level++
	return p.retryAfterLocked()
}

// RetryAfter is the Retry-After a refusal now would get, not counting it.
func (p *Pressure) RetryAfter() time.Duration {
	if p == nil {
		return DefaultRetryAfter
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.decayLocked()
	return p.retryAfterLocked()
}

func (p *Pressure) decayLocked() {
	now := p.now()
	if !p.at.IsZero() && now.After(p.at) {
		p.level *= math.Exp(-float64(now.Sub(p.at)) / float64(PressureWindow))
	}
	p.at = now
}

func (p *Pressure) retryAfterLocked() time.Duration {
	perSecond := p.level / PressureWindow.Seconds()
	steps := min(math.Floor(perSecond/PressureStep), MaxPressureRetryAfter.Seconds())
	return min(time.Second+time.Duration(steps)*time.Second, MaxPressureRetryAfter)
}
