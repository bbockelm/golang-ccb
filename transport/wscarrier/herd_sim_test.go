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
// once after the outside broker restarts, through the cap on pipes not yet
// authorized. Each node dials after cedar's reconnect delay (random under
// 15 s, then 30 s, then 60 s) and, if refused, again after the larger of
// cedar's next delay and -- when it honours Retry-After -- the broker's
// Retry-After plus the client's jitter.

type herdEvent struct {
	t      float64
	node   int
	freeUp bool // an admitted pipe is authorized, freeing its place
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

type herdResult struct {
	allIn, median float64 // seconds until every node, and half of them, were admitted
	refusals      int
}

// herdMode is how refused nodes are told when to return.
type herdMode int

const (
	ignoreRetryAfter herdMode = iota // cedar's own reconnect delay only
	scheduled                        // the broker's Schedule, honoured with the client's jitter
	previous                         // the formula Schedule replaced, for the record
)

// previousRetryAfter is the formula Schedule replaced: one second plus one
// for every five refusals a second over the last ten, up to a minute, which
// clients honoured with jitter of up to half again.
type previousRetryAfter struct{ level, at float64 }

func (p *previousRetryAfter) refuse(now float64) float64 {
	p.level = p.level*math.Exp(-(now-p.at)/10) + 1
	p.at = now
	return math.Min(1+math.Floor(p.level/10/5), 60)
}

func cedarReconnectDelay(r *rand.Rand, attempt int) float64 {
	switch {
	case attempt <= 1:
		return r.Float64() * 15
	case attempt == 2:
		return r.Float64() * 30
	}
	return r.Float64() * 60
}

func simulateHerd(nodes, unauthCap int, authTime float64, mode herdMode, seed uint64) herdResult {
	r := rand.New(rand.NewPCG(seed, seed))
	base := time.Unix(1_800_000_000, 0)
	var now float64
	sched := NewSchedule(func() time.Time { return base.Add(time.Duration(now * float64(time.Second))) }, unauthCap)
	q := &herdQueue{}
	attempt := make([]int, nodes)
	for i := range nodes {
		attempt[i] = 1
		heap.Push(q, herdEvent{t: cedarReconnectDelay(r, 1), node: i})
	}
	var res herdResult
	var prev previousRetryAfter
	held, admitted := 0, 0
	var admits []float64
	for q.Len() > 0 && admitted < nodes {
		e := heap.Pop(q).(herdEvent)
		now = e.t
		if e.freeUp {
			held--
			sched.Held(time.Duration(authTime * float64(time.Second)))
			continue
		}
		if held < unauthCap {
			held++
			admitted++
			admits = append(admits, now)
			heap.Push(q, herdEvent{t: now + authTime, freeUp: true})
			continue
		}
		res.refusals++
		ra := sched.Refuse().Seconds()
		attempt[e.node]++
		next := cedarReconnectDelay(r, attempt[e.node])
		switch mode {
		case scheduled:
			// As notePacing: up to a tenth again, at most RetryJitterMax.
			jitter := r.Float64() * math.Min(ra/10, RetryJitterMax.Seconds())
			next = math.Max(next, ra+jitter)
		case previous:
			old := prev.refuse(now)
			next = math.Max(next, old+r.Float64()*old/2)
		}
		heap.Push(q, herdEvent{t: now + next, node: e.node})
	}
	sort.Float64s(admits)
	res.allIn = admits[len(admits)-1]
	res.median = admits[len(admits)/2]
	return res
}

// Honouring the broker's scheduled Retry-After brings a reconnecting pool in
// no later than ignoring it -- every node, and the median node -- and with no
// more refusals; where the pool is far larger than the broker admits in
// cedar's reconnect delays, with clearly fewer.
func TestHerdReconnectsNoSlowerWithSchedule(t *testing.T) {
	for _, sc := range []struct {
		nodes, unauthCap int
		authTime         float64
		fewerRefusals    bool
	}{
		{5000, 256, 2, false},
		{20000, 512, 2, false},
		{20000, 512, 0.5, false},
		{50000, 512, 2, true},
	} {
		var ignore, sched, prev herdResult
		const runs = 5
		for seed := range uint64(runs) {
			for _, m := range []struct {
				mode herdMode
				into *herdResult
			}{{ignoreRetryAfter, &ignore}, {scheduled, &sched}, {previous, &prev}} {
				x := simulateHerd(sc.nodes, sc.unauthCap, sc.authTime, m.mode, seed+1)
				m.into.allIn += x.allIn / runs
				m.into.median += x.median / runs
				m.into.refusals += x.refusals / runs
			}
		}
		t.Logf("%d nodes, cap %d, %.1fs to authorize -- all in / median / refusals: ignoring Retry-After %.1fs / %.1fs / %d; scheduled %.1fs / %.1fs / %d; previous formula %.1fs / %.1fs / %d",
			sc.nodes, sc.unauthCap, sc.authTime, ignore.allIn, ignore.median, ignore.refusals,
			sched.allIn, sched.median, sched.refusals, prev.allIn, prev.median, prev.refusals)
		if sched.allIn > ignore.allIn*1.05 {
			t.Errorf("%d nodes: with the schedule every node is in at %.1fs, later than %.1fs ignoring it", sc.nodes, sched.allIn, ignore.allIn)
		}
		if sched.median > ignore.median*1.05 {
			t.Errorf("%d nodes: with the schedule the median node is in at %.1fs, later than %.1fs ignoring it", sc.nodes, sched.median, ignore.median)
		}
		if float64(sched.refusals) > float64(ignore.refusals)*1.02 {
			t.Errorf("%d nodes: %d refusals with the schedule, more than %d ignoring it", sc.nodes, sched.refusals, ignore.refusals)
		}
		if sc.fewerRefusals && float64(sched.refusals) > float64(ignore.refusals)*0.8 {
			t.Errorf("%d nodes: %d refusals with the schedule, not clearly fewer than %d ignoring it", sc.nodes, sched.refusals, ignore.refusals)
		}
	}
}
