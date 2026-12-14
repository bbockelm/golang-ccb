package httpcarrier

import "time"

// usedIDs remembers the session IDs that have started a session, each until
// its expiry, so an ID starts one session only. It holds at most max IDs:
// when full, no new session can start until IDs expire, and none is forgotten
// early.
//
// IDs are kept in buckets by the second they expire in, so pruning visits only
// the IDs that have expired, however many are held. It is not safe for
// concurrent use; the Server's mutex guards it.
type usedIDs struct {
	ids     map[string]struct{}
	buckets map[int64][]string // expiry second -> the IDs expiring in it
	next    int64              // the earliest second not yet pruned
	max     int
}

func newUsedIDs(max int, now time.Time) *usedIDs {
	return &usedIDs{
		ids:     make(map[string]struct{}),
		buckets: make(map[int64][]string),
		next:    now.Unix(),
		max:     max,
	}
}

func (u *usedIDs) has(id string) bool {
	_, ok := u.ids[id]
	return ok
}

// pruned reports whether IDs expiring at expiry may already have been
// forgotten: prune has passed that second. After the clock steps back, such an
// ID can look unexpired yet be missing from the set, so it is refused.
func (u *usedIDs) pruned(expiry time.Time) bool { return expiry.Unix() < u.next }

func (u *usedIDs) full() bool { return len(u.ids) >= u.max }

func (u *usedIDs) len() int { return len(u.ids) }

// untilFreed is how long from now until at least k of the IDs held have
// expired and prune can forget them -- prune forgets a second's IDs once the
// clock is past that second -- or until the last of them, if fewer are held.
// At least a second.
func (u *usedIDs) untilFreed(now time.Time, k int) time.Duration {
	last := int64(-1)
	for sec := range u.buckets {
		last = max(last, sec)
	}
	if last < 0 {
		return time.Second
	}
	freed := 0
	sec := u.next
	for ; sec < last; sec++ {
		if freed += len(u.buckets[sec]); freed >= k {
			break
		}
	}
	return max(time.Unix(sec+1, 0).Sub(now), time.Second)
}

// add remembers id until expiry. An expiry second prune has already passed
// (the clock stepped back) goes in the next second prune will visit, so the ID
// is still forgotten, no earlier than its expiry.
func (u *usedIDs) add(id string, expiry time.Time) {
	u.ids[id] = struct{}{}
	sec := max(expiry.Unix(), u.next)
	u.buckets[sec] = append(u.buckets[sec], id)
}

// prune forgets the IDs whose expiry second has passed, and returns how many
// it visited: only those, whatever the size of the set.
func (u *usedIDs) prune(now time.Time) int {
	visited := 0
	end := now.Unix()
	if end-u.next > int64(len(u.buckets)) {
		// A gap wider than the buckets held (the clock stepped forward, or
		// was set long after the broker started): visit the buckets rather
		// than every second in between.
		for sec, ids := range u.buckets {
			if sec < end {
				for _, id := range ids {
					delete(u.ids, id)
					visited++
				}
				delete(u.buckets, sec)
			}
		}
		u.next = end
		return visited
	}
	for ; u.next < end; u.next++ {
		for _, id := range u.buckets[u.next] {
			delete(u.ids, id)
			visited++
		}
		delete(u.buckets, u.next)
	}
	return visited
}

// usedIDLimit sizes the used-ID set from the HTTPS carrier's own session
// limit, whose sessions are all it holds IDs for: 64 IDs per session slot,
// and at least 100,000 -- a sustained rate of sessions started and ended of
// limit/sessionIDLifetime a second, past which new sessions wait.
func usedIDLimit(maxSessions int) int { return max(100_000, 64*maxSessions) }
