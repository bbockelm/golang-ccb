package ccbserver

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"testing"
	"time"
)

// A demotion saved to the trust file survives a restart: the block's
// lockouts are saved with it, so its first authorization afterwards does
// not outnumber them.
func TestPersistedDemotionSurvivesRestart(t *testing.T) {
	clk := newFakeClock()
	path := filepath.Join(t.TempDir(), TrustFileName)
	lm, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if _, err := lm.blocks.load(path); err != nil {
		t.Fatal(err)
	}
	lm.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
	for _, ip := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"} {
		lockOutFor(t, lm, ip)
	}
	if known(lm, "198.51.100.1") {
		t.Fatal("setup: not demoted")
	}
	lm.blocks.saveIfDue(clk.now(), true)

	clk.advance(time.Minute)
	lm2, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if _, err := lm2.blocks.load(path); err != nil {
		t.Fatal(err)
	}
	lm2.noteTrusted(ep("198.51.100.1"), trustCauseCommand)
	if known(lm2, "198.51.100.1") {
		t.Error("a block demoted a minute before the restart is known again after one authorization")
	}
}

// A new block in a full table: the oldest of a sample makes room, without
// scanning the table under the lock every admission reads.
func BenchmarkTrustEvictWhenFull(b *testing.B) {
	clk := newFakeClock()
	lm, err := newLimiter(DefaultLimits(), slog.New(slog.DiscardHandler))
	if err != nil {
		b.Fatal(err)
	}
	lm.blocks.now = clk.now
	for i := range maxTrustBlocks {
		lm.noteTrusted(ep(fmt.Sprintf("10.%d.%d.1", i/256, i%256)), trustCauseCommand)
	}
	b.ResetTimer()
	for i := range b.N {
		clk.advance(time.Millisecond)
		lm.blocks.success(ep(fmt.Sprintf("%d.%d.%d.1", 11+i/65536%100, i/256%256, i%256)).addr)
	}
}
