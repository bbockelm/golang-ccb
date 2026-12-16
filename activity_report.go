package ccbserver

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ActivityGroup is what the rows of an ActivityReport stand for.
type ActivityGroup string

const (
	// ByAddress is one row per address, as the per-source limits and
	// lockouts count them.
	ByAddress ActivityGroup = "address"
	// ByNetwork is one row per /24 (IPv4) or /48 (IPv6).
	ByNetwork ActivityGroup = "network"
	// ByASN is one row per origin AS, from the prefix-to-AS table.
	ByASN ActivityGroup = "asn"
	// ByClass is one row per rate-limit class.
	ByClass ActivityGroup = "class"
)

// ActivityGroups lists the groups, in the order `htc-ccb top` steps through.
var ActivityGroups = []ActivityGroup{ByAddress, ByNetwork, ByASN, ByClass}

// ActivitySorts lists the columns an ActivityReport sorts by, highest first
// but for "name".
var ActivitySorts = []string{"daemons", "relays", "registrations", "drops", "requests", "refusals", "up", "down", "locked", "name"}

// ActivityQuery asks for an ActivityReport. The zero value asks for every
// address, most daemons first.
type ActivityQuery struct {
	By   ActivityGroup `json:"by,omitempty"`
	Sort string        `json:"sort,omitempty"`
	// Limit is the most rows to return, 0 for all of them.
	Limit int `json:"limit,omitempty"`
	// CCBID asks about one registration instead: its number, or a contact
	// this broker gave out.
	CCBID string `json:"ccbid,omitempty"`
}

// ActivityReport is what the broker and its peers are doing. Counts are over
// the last minute and data rates over the last ten seconds.
type ActivityReport struct {
	Time          time.Time `json:"time"`
	UptimeSeconds int64     `json:"uptime_seconds"`
	PublicAddress string    `json:"public_address"`
	MemoryBytes   uint64    `json:"memory_bytes"`
	LockoutMode   string    `json:"lockout_mode"`

	// Total is the whole broker. Its Up is what the daemons sent and Down
	// what they were sent. The counts are not the sum of the rows': a relay
	// has an end in two of them.
	Total ActivityRow   `json:"total"`
	By    ActivityGroup `json:"by"`
	Sort  string        `json:"sort"`
	Rows  []ActivityRow `json:"rows"`
	// RowCount is how many rows there are before ActivityQuery.Limit.
	RowCount int `json:"row_count"`
	// Note says what the report lacks, if anything.
	Note string `json:"note,omitempty"`

	// Registration answers ActivityQuery.CCBID; the rows are then empty.
	Registration *ActivityRegistration `json:"registration,omitempty"`
}

// ActivityRow is one address, or group of them.
type ActivityRow struct {
	Name string `json:"name"`
	// Addresses is how many addresses the row covers.
	Addresses int `json:"addresses"`

	Daemons int `json:"daemons"` // registered now
	Relays  int `json:"relays"`  // running now

	Registrations int64 `json:"registrations_per_minute"`
	Drops         int64 `json:"drops_per_minute"`
	Requests      int64 `json:"requests_per_minute"`
	Refusals      int64 `json:"refusals_per_minute"`

	// Up is bytes a second the addresses sent over relays, Down what they
	// were sent.
	Up   float64 `json:"up_bytes_per_second"`
	Down float64 `json:"down_bytes_per_second"`

	// DropReason and RefusalReason are the most common since the broker
	// started, or last forgot the address.
	DropReason    string `json:"drop_reason,omitempty"`
	RefusalReason string `json:"refusal_reason,omitempty"`

	// LockedOut is how many of the row's addresses are locked out, and
	// LockedOutUntil when the last of those ends. WouldLockOut counts the
	// lockouts of observe mode, which refuse nothing.
	LockedOut      int        `json:"locked_out"`
	LockedOutUntil *time.Time `json:"locked_out_until,omitempty"`
	WouldLockOut   int        `json:"would_lock_out,omitempty"`

	drops, refus []reasonCount
}

// ActivityRegistration is what the broker knows of one ccbid.
type ActivityRegistration struct {
	CCBID     uint64 `json:"ccbid"`
	Known     bool   `json:"known"` // the broker holds its record
	Connected bool   `json:"connected"`
	Name      string `json:"name,omitempty"`
	// Address is where the daemon is connected from, or last was.
	Address string `json:"address,omitempty"`
	// Since is when it registered if it is connected, else when its
	// connection ended or, if that was before a restart, was last recorded.
	Since *time.Time `json:"since,omitempty"`
	// LastHeard is when a connected daemon last sent anything.
	LastHeard       *time.Time `json:"last_heard,omitempty"`
	PendingRequests int64      `json:"pending_requests,omitempty"`
	Carrier         bool       `json:"carrier,omitempty"` // registered over a carrier
}

// Labels of the rows that stand for no one address.
const (
	rowNoAddress = "(no address)"
	rowUntracked = "(not tracked)"
	rowNoASN     = "(no AS)"
)

// Activity reports what the broker and its peers are doing now.
func (s *Server) Activity(q ActivityQuery) (ActivityReport, error) {
	if q.By == "" {
		q.By = ByAddress
	}
	if q.Sort == "" {
		q.Sort = ActivitySorts[0]
	}
	if !slices.Contains(ActivityGroups, q.By) {
		return ActivityReport{}, fmt.Errorf("cannot group by %q", q.By)
	}
	if !slices.Contains(ActivitySorts, q.Sort) {
		return ActivityReport{}, fmt.Errorf("cannot sort by %q", q.Sort)
	}
	if q.Limit < 0 {
		return ActivityReport{}, errors.New("a negative limit")
	}
	now := time.Now()
	rep := ActivityReport{
		Time:          now.UTC(),
		UptimeSeconds: int64(now.Sub(s.stats.start) / time.Second),
		PublicAddress: s.cfg.PublicAddress,
		MemoryBytes:   memoryInUse(),
		LockoutMode:   string(s.limits.rep.currentMode()),
		By:            q.By,
		Sort:          q.Sort,
		Rows:          []ActivityRow{},
	}
	if q.CCBID != "" {
		r, err := s.registration(q.CCBID)
		rep.Registration = r
		return rep, err
	}

	snap := s.activity.snapshot()
	p := s.limits.policy()
	g := activityGrouper{by: q.By, p: p, orgs: s.limits.rep.orgs.Load(), rows: map[string]*ActivityRow{}}
	if q.By == ByASN && p.asn == nil {
		rep.Note = "no prefix-to-AS table is loaded"
	}
	for _, u := range snap.sources {
		r := g.row(u.key)
		r.Addresses++
		r.add(u)
	}
	if u := snap.untracked; u.live > 0 || u.relaying > 0 || u.minute != (activityCounts{}) {
		r := g.named(rowUntracked)
		r.add(u)
	}
	rep.Total.add(snap.total)
	rep.Total.Name = "total"
	rep.Total.Addresses = len(snap.sources)
	for _, b := range s.limits.rep.lockouts(now) {
		r := g.row(b.key)
		if r.Addresses == 0 {
			r.Addresses = 1 // locked out, and nothing else remembered of it
		}
		for _, r := range []*ActivityRow{r, &rep.Total} {
			if b.observed {
				r.WouldLockOut++
				continue
			}
			r.LockedOut++
			if r.LockedOutUntil == nil || b.until.After(*r.LockedOutUntil) {
				until := b.until.UTC()
				r.LockedOutUntil = &until
			}
		}
	}
	rep.Total.finish()
	for _, r := range g.rows {
		r.finish()
		rep.Rows = append(rep.Rows, *r)
	}
	sortActivity(rep.Rows, q.Sort)
	rep.RowCount = len(rep.Rows)
	if q.Limit > 0 && len(rep.Rows) > q.Limit {
		rep.Rows = rep.Rows[:q.Limit]
	}
	return rep, nil
}

// activityGrouper gathers sources into rows.
type activityGrouper struct {
	by   ActivityGroup
	p    *policy
	orgs *ASNOrgTable
	rows map[string]*ActivityRow
}

func (g *activityGrouper) named(name string) *ActivityRow {
	r := g.rows[name]
	if r == nil {
		r = &ActivityRow{Name: name}
		g.rows[name] = r
	}
	return r
}

// row is the row key belongs in.
func (g *activityGrouper) row(key netip.Prefix) *ActivityRow {
	switch a := key.Addr(); {
	case g.by == ByClass:
		return g.named(g.p.classify(a).name)
	case !a.IsValid():
		return g.named(rowNoAddress)
	case g.by == ByNetwork:
		bits := 48
		if a.Is4() {
			bits = 24
		}
		return g.named(netip.PrefixFrom(a, min(bits, key.Bits())).Masked().String())
	case g.by == ByASN:
		return g.named(g.asnName(g.p.origins(a)))
	}
	return g.named(prefixText(key))
}

// asnName is "AS64496 Example Networks (US)", or the numbers alone where the
// AS organizations table does not name the holder.
func (g *activityGrouper) asnName(asns []uint32) string {
	if len(asns) == 0 {
		return rowNoASN
	}
	parts := make([]string, len(asns))
	for i, n := range asns {
		if parts[i] = g.orgs.Describe([]uint32{n}); parts[i] == "" {
			parts[i] = "AS" + strconv.FormatUint(uint64(n), 10)
		}
	}
	return strings.Join(parts, "; ")
}

func (r *ActivityRow) add(u activityUse) {
	r.Daemons += u.live
	r.Relays += u.relaying
	r.Registrations += int64(u.minute.registrations)
	r.Drops += int64(u.minute.drops)
	r.Requests += int64(u.minute.requests)
	r.Refusals += int64(u.minute.refusals)
	r.Up += u.up
	r.Down += u.down
	r.drops = mergeReasons(r.drops, u.drops)
	r.refus = mergeReasons(r.refus, u.refus)
}

func mergeReasons(into, from []reasonCount) []reasonCount {
next:
	for _, f := range from {
		for i := range into {
			if into[i].reason == f.reason {
				into[i].n += f.n
				continue next
			}
		}
		into = append(into, f)
	}
	return into
}

func (r *ActivityRow) finish() {
	r.DropReason, r.RefusalReason = topReason(r.drops), topReason(r.refus)
}

func sortActivity(rows []ActivityRow, by string) {
	value := func(r *ActivityRow) float64 {
		switch by {
		case "daemons":
			return float64(r.Daemons)
		case "relays":
			return float64(r.Relays)
		case "registrations":
			return float64(r.Registrations)
		case "drops":
			return float64(r.Drops)
		case "requests":
			return float64(r.Requests)
		case "refusals":
			return float64(r.Refusals)
		case "up":
			return r.Up
		case "down":
			return r.Down
		case "locked":
			// The lockouts in force, then the observed ones.
			return float64(r.LockedOut) + float64(r.WouldLockOut)/1e6
		}
		return 0
	}
	slices.SortFunc(rows, func(a, b ActivityRow) int {
		return cmp.Or(cmp.Compare(value(&b), value(&a)), strings.Compare(a.Name, b.Name))
	})
}

// activeLockout is a source locked out now.
type activeLockout struct {
	key      netip.Prefix
	until    time.Time
	observed bool
}

// lockouts lists the sources locked out at now. One locked out on both
// tracks is listed once, under the lockout that is enforced or ends later.
func (r *reputation) lockouts(now time.Time) []activeLockout {
	r.mu.Lock()
	defer r.mu.Unlock()
	bySource := map[srcKey]activeLockout{}
	for k, b := range r.bans {
		if !now.Before(b.until) {
			continue
		}
		l := activeLockout{until: b.until, observed: b.observed}
		if p, err := netip.ParsePrefix(k.src.source); err == nil {
			l.key = p
		} else if a, err := netip.ParseAddr(k.src.source); err == nil {
			l.key = netip.PrefixFrom(a, a.BitLen())
		}
		old, seen := bySource[k.src]
		if !seen || (old.observed && !l.observed) || (old.observed == l.observed && l.until.After(old.until)) {
			bySource[k.src] = l
		}
	}
	out := make([]activeLockout, 0, len(bySource))
	for _, l := range bySource {
		out = append(out, l)
	}
	return out
}

// registration looks up one ccbid: a number, or a contact ending in "#<n>".
func (s *Server) registration(ccbid string) (*ActivityRegistration, error) {
	id, ok := parseTargetID(ccbid)
	if !ok {
		if id, ok = parseContactID(ccbid); !ok {
			return nil, fmt.Errorf("%q is not a ccbid", ccbid)
		}
	}
	r := &ActivityRegistration{CCBID: id}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec := s.reconnects[id]; rec != nil {
		at := rec.UpdatedAt.UTC()
		r.Known, r.Name, r.Address, r.Since = true, rec.Name, rec.PeerIP, &at
	}
	if t := s.targets[id]; t != nil {
		since, heard := t.registeredAt.UTC(), time.Unix(0, t.lastHeard.Load()).UTC()
		r.Known, r.Connected, r.Name = true, true, t.name
		r.Address = addrString(t.conn)
		r.Since, r.LastHeard = &since, &heard
		r.PendingRequests, r.Carrier = t.pending.Load(), t.carrierID != 0
	}
	return r, nil
}

// memoryInUse is the memory the process holds from the operating system, as
// the Go runtime counts it: what a container's limit is charged, but for the
// binary itself.
func memoryInUse() uint64 {
	m := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(m)
	return m[0].Value.Uint64() - m[1].Value.Uint64()
}
