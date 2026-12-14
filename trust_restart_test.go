package ccbserver

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// A restart keeps a block's successes of the day as well as its lockouts:
// a busy known block with two lockouts on file is not demoted by one more
// lockout after a restart, since its authorizations still outnumber them.
func TestRestartKeepsSuccessesWithLockouts(t *testing.T) {
	clk := newFakeClock()
	path := filepath.Join(t.TempDir(), TrustFileName)
	lm, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if _, err := lm.blocks.load(path); err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		lm.noteTrusted(ep(fmt.Sprintf("198.51.100.%d", 100+i)), trustCauseRegistration)
	}
	lockOutFor(t, lm, "198.51.100.7")
	lockOutFor(t, lm, "198.51.100.8")
	if !known(lm, "198.51.100.1") {
		t.Fatal("setup: demoted")
	}
	lm.blocks.saveIfDue(clk.now(), true)

	clk.advance(time.Minute)
	lm2, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if _, err := lm2.blocks.load(path); err != nil {
		t.Fatal(err)
	}
	lockOutFor(t, lm2, "198.51.100.9")
	if !known(lm2, "198.51.100.1") {
		t.Error("one lockout after a restart demoted a block with 50 authorizations against 2 lockouts in the day")
	}
}

// Saved success hours are read back clamped: an hour in the future counts as
// now's, and one more than a day old not at all.
func TestRestartSuccessHoursClamped(t *testing.T) {
	clk := newFakeClock()
	now := unixHour(clk.now())
	var st blockState
	st.loadSuccesses([]trustFileHour{
		{Hour: now + 100, Count: 5},
		{Hour: now - 3, Count: 2},
		{Hour: now - 24, Count: 7},
		{Hour: now - 1000, Count: 9},
	}, clk.now())
	if got := st.successes(clk.now()); got != 7 {
		t.Fatalf("%d successes loaded, want 7 (5 from the future as now, 2 from three hours ago)", got)
	}
	saved := st.savedSuccesses(clk.now())
	if len(saved) != 2 || saved[0] != (trustFileHour{Hour: now - 3, Count: 2}) || saved[1] != (trustFileHour{Hour: now, Count: 5}) {
		t.Fatalf("saved %+v", saved)
	}
	clk.advance(22 * time.Hour)
	if got := st.successes(clk.now()); got != 5 {
		t.Fatalf("%d successes 22 hours on, want the 5 of the last day", got)
	}
}
