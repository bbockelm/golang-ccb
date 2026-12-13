package wscarrier

import (
	"container/heap"
	"math"
	"math/rand/v2"
	"sort"
	"testing"
	"time"
)

// A discrete-event simulation of a pool of inside brokers reconnecting at
// once after the outside broker restarts, through one of the broker's
// limits. Each node dials after cedar's reconnect delay (random under a
// quarter of its reconnect interval, then a half, then the whole) and, if
// refused, again after the larger of cedar's next delay and -- when it
// honours Retry-After -- the broker's Retry-After, in whole seconds as the
// header carries it, plus the client's jitter. Peers that ignore Retry-After
// may add refusals at the same limit, and hold places of their own.

type herdEvent struct {
	t      float64
	node   int
	freeUp bool // a place is let go
	flood  bool // a peer that ignores Retry-After
	held   float64
}

type herdQueue []herdEvent

func (q herdQueue) Len() int           { return len(q) }
func (q herdQueue) Less(i, j int) bool { return q[i].t < q[j].t }
func (q herdQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *herdQueue) Push(x any)        { *q = append(*q, x.(herdEvent)) }
func (q *herdQueue) Pop() any {
	o := *q
	x := o[len(o)-1]
	*q = o[:len(o)-1]
	return x
}

// herdCase is one scenario.
type herdCase struct {
	name         string
	nodes, cap   int
	hold         float64 // seconds a node holds its place
	slowFrac     float64 // fraction of nodes that hold theirs slowHold instead
	slowHold     float64
	reconnect    float64 // cedar's reconnect interval; 0 means 60 s
	sessions     bool    // the session limit: places held for life, let go at random
	floodRate    float64 // refusals a second from peers ignoring Retry-After
	floodHold    int     // places those peers take whenever one is free
	floodHoldFor float64
}

type herdResult struct {
	allIn, median float64
	refusals      int
}

func (c herdCase) simulate(honour bool, seed uint64) herdResult {
	r := rand.New(rand.NewPCG(seed, seed))
	base := time.Unix(1_800_000_000, 0)
	var now float64
	clock := func() time.Time { return base.Add(time.Duration(now * float64(time.Second))) }
	sched := NewSchedule(clock, c.cap)
	if c.sessions {
		sched = NewReleaseSchedule(clock, c.cap)
	}
	reconnect := c.reconnect
	if reconnect == 0 {
		reconnect = 60
	}
	delay := func(attempt int) float64 {
		switch {
		case attempt <= 1:
			return r.Float64() * reconnect / 4
		case attempt == 2:
			return r.Float64() * reconnect / 2
		}
		return r.Float64() * reconnect
	}
	q := &herdQueue{}
	attempt := make([]int, c.nodes)
	for i := range c.nodes {
		attempt[i] = 1
		heap.Push(q, herdEvent{t: delay(1), node: i})
	}
	if c.floodRate > 0 {
		heap.Push(q, herdEvent{flood: true})
	}
	held, floodHeld, admitted := 0, 0, 0
	var admits []float64
	var res herdResult
	if c.sessions {
		// The pool's own sessions already fill the limit when the rest
		// reconnect; they end at random.
		for range c.cap {
			held++
			life := r.ExpFloat64() * c.hold
			heap.Push(q, herdEvent{t: life, freeUp: true, held: life})
		}
	}
	for q.Len() > 0 && admitted < c.nodes {
		e := heap.Pop(q).(herdEvent)
		now = e.t
		switch {
		case e.freeUp:
			held--
			if e.flood {
				floodHeld--
			}
			sched.Held(time.Duration(e.held * float64(time.Second)))
			continue
		case e.flood:
			heap.Push(q, herdEvent{t: now + 1/c.floodRate, flood: true})
			if held < c.cap && floodHeld < c.floodHold {
				held++
				floodHeld++
				heap.Push(q, herdEvent{t: now + c.floodHoldFor, freeUp: true, flood: true, held: c.floodHoldFor})
			} else if held >= c.cap {
				sched.Refuse()
			}
			continue
		}
		if held < c.cap {
			held++
			admitted++
			admits = append(admits, now)
			h := c.hold
			switch {
			case c.sessions:
				h = r.ExpFloat64() * c.hold
			case r.Float64() < c.slowFrac:
				h = c.slowHold
			}
			heap.Push(q, herdEvent{t: now + h, freeUp: true, held: h})
			continue
		}
		res.refusals++
		ra := math.Ceil(sched.Refuse().Seconds()) // whole seconds, as SetRetryAfter sends it
		attempt[e.node]++
		next := delay(attempt[e.node])
		if honour {
			// As notePacing: up to a tenth again, at most RetryJitterMax.
			next = math.Max(next, ra+r.Float64()*math.Min(ra/10, RetryJitterMax.Seconds()))
		}
		heap.Push(q, herdEvent{t: now + next, node: e.node})
	}
	sort.Float64s(admits)
	res.allIn = admits[len(admits)-1]
	res.median = admits[len(admits)/2]
	return res
}

// Honouring the broker's scheduled Retry-After brings a reconnecting pool in
// no materially later than ignoring it -- every node, and the median node --
// in every scenario, including those where peers that ignore Retry-After
// keep the limit busy and push its schedule; and with no more refusals,
// clearly fewer where cedar's reconnect delays are short. The cap on the
// Retry-After is what keeps the peers that ignore it from making the others
// later: refusals of theirs move the schedule too.
func TestHerdReconnectsNoSlowerWithSchedule(t *testing.T) {
	cases := []struct {
		herdCase
		fewerRefusals bool
	}{
		{herdCase{name: "5k, 256, 2 s", nodes: 5000, cap: 256, hold: 2}, false},
		{herdCase{name: "20k, 512, 2 s", nodes: 20000, cap: 512, hold: 2}, false},
		{herdCase{name: "20k, 512, 0.5 s", nodes: 20000, cap: 512, hold: 0.5}, false},
		{herdCase{name: "50k, 512, 2 s", nodes: 50000, cap: 512, hold: 2}, false},
		{herdCase{name: "50k, 512, 2 s, reconnect 10 s", nodes: 50000, cap: 512, hold: 2, reconnect: 10}, true},
		{herdCase{name: "20k, 512, a tenth holding 60 s", nodes: 20000, cap: 512, hold: 2, slowFrac: 0.1, slowHold: 60}, false},
		{herdCase{name: "5k, 256, others refused 1000/s", nodes: 5000, cap: 256, hold: 2, floodRate: 1000}, false},
		{herdCase{name: "5k, 256, others refused 1000/s holding 64", nodes: 5000, cap: 256, hold: 2, floodRate: 1000, floodHold: 64, floodHoldFor: 2}, false},
		{herdCase{name: "1k, 256, others refused 1000/s holding 200 for 15 s", nodes: 1000, cap: 256, hold: 2, floodRate: 1000, floodHold: 200, floodHoldFor: 15}, false},
		{herdCase{name: "1k, 256, others refused 1000/s holding 250 for 15 s", nodes: 1000, cap: 256, hold: 2, floodRate: 1000, floodHold: 250, floodHoldFor: 15}, false},
		{herdCase{name: "sessions: 1024 held for an hour on average, 1k more", nodes: 1000, cap: 1024, hold: 3600, sessions: true}, false},
		{herdCase{name: "sessions: 1024 held for 10 min on average, 2k more", nodes: 2000, cap: 1024, hold: 600, sessions: true}, false},
	}
	for _, sc := range cases {
		var ignore, sched herdResult
		runs := 3
		if raceDetector {
			runs = 1 // the same model, an order of magnitude slower
		}
		for seed := range uint64(runs) {
			a := sc.simulate(false, seed+1)
			b := sc.simulate(true, seed+1)
			ignore.allIn += a.allIn / float64(runs)
			ignore.median += a.median / float64(runs)
			ignore.refusals += a.refusals / runs
			sched.allIn += b.allIn / float64(runs)
			sched.median += b.median / float64(runs)
			sched.refusals += b.refusals / runs
		}
		t.Logf("%s -- all in / median / refusals: ignoring Retry-After %.1fs / %.1fs / %d; scheduled %.1fs / %.1fs / %d",
			sc.name, ignore.allIn, ignore.median, ignore.refusals, sched.allIn, sched.median, sched.refusals)
		// A second of slack: Retry-After is whole seconds. Every node in is
		// the latest of thousands, and noisier than the median.
		if sched.allIn > ignore.allIn*1.10+1 {
			t.Errorf("%s: with the schedule every node is in at %.1fs, later than %.1fs ignoring it", sc.name, sched.allIn, ignore.allIn)
		}
		if sched.median > ignore.median*1.05+1 {
			t.Errorf("%s: with the schedule the median node is in at %.1fs, later than %.1fs ignoring it", sc.name, sched.median, ignore.median)
		}
		if float64(sched.refusals) > float64(ignore.refusals)*1.02 {
			t.Errorf("%s: %d refusals with the schedule, more than %d ignoring it", sc.name, sched.refusals, ignore.refusals)
		}
		if sc.fewerRefusals && float64(sched.refusals) > float64(ignore.refusals)*0.8 {
			t.Errorf("%s: %d refusals with the schedule, not clearly fewer than %d ignoring it", sc.name, sched.refusals, ignore.refusals)
		}
	}
}
