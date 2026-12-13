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

func (u *usedIDs) full() bool { return len(u.ids) >= u.max }

func (u *usedIDs) len() int { return len(u.ids) }

// add remembers id until expiry.
func (u *usedIDs) add(id string, expiry time.Time) {
	u.ids[id] = struct{}{}
	sec := expiry.Unix()
	u.buckets[sec] = append(u.buckets[sec], id)
}

// prune forgets the IDs whose expiry second has passed, and returns how many
// it visited: only those, whatever the size of the set.
func (u *usedIDs) prune(now time.Time) int {
	visited := 0
	for ; u.next < now.Unix(); u.next++ {
		for _, id := range u.buckets[u.next] {
			delete(u.ids, id)
			visited++
		}
		delete(u.buckets, u.next)
	}
	return visited
}

// usedIDLimit sizes the used-ID set: 64 IDs per session slot, and at least
// 100,000 -- a sustained rate of sessions started and ended of
// limit/sessionIDLifetime a second, past which new sessions wait.
func usedIDLimit(maxSessions int) int { return max(100_000, 64*maxSessions) }
