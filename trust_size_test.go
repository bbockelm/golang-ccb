package ccbserver

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A full table of blocks that authorize every hour saves a file load reads
// back whole.
func TestFullTableFileLoads(t *testing.T) {
	if testing.Short() {
		t.Skip("fills the table")
	}
	clk := newFakeClock()
	path := filepath.Join(t.TempDir(), TrustFileName)
	lm, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if _, err := lm.blocks.load(path); err != nil {
		t.Fatal(err)
	}
	for range 24 {
		for i := range maxTrustBlocks {
			lm.blocks.success(ep(fmt.Sprintf("10.%d.%d.1", i/256, i%256)).addr)
		}
		clk.advance(time.Hour)
	}
	lm.blocks.saveIfDue(clk.now(), true)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("trust file: %d bytes for %d blocks (load cap %d)", fi.Size(), maxTrustBlocks, maxTrustFileSize)
	lm2, _, _ := trustLimiter(t, DefaultLimits(), clk)
	n, err := lm2.blocks.load(path)
	if err != nil || n != maxTrustBlocks {
		t.Fatalf("reloaded %d of %d blocks: %v", n, maxTrustBlocks, err)
	}
}

// busyBlocks puts n blocks in lm's table, block i last successful i minutes
// after the first, each with lockouts and successes in the last day.
func busyBlocks(t *testing.T, lm *limiter, clk *fakeClock, n int) {
	t.Helper()
	for i := range n {
		clk.advance(time.Minute)
		ip := fmt.Sprintf("10.0.%d.1", i)
		lm.noteTrusted(ep(ip), trustCauseCommand)
		lm.blocks.mu.Lock()
		st := lm.blocks.blocks[blockOf(netip.MustParseAddr(ip))]
		for k := range maxLockoutNotes {
			st.lockouts = append(st.lockouts, lockoutNote{at: clk.now(), source: fmt.Sprintf("10.0.%d.%d", i, k)})
		}
		lm.blocks.mu.Unlock()
	}
}

// A save never writes more than load reads: past the budget the least
// recently active blocks are saved without their lockouts and successes,
// and then left out.
func TestTrustFileStaysLoadable(t *testing.T) {
	old := trustSaveBudget
	t.Cleanup(func() { trustSaveBudget = old })
	clk := newFakeClock()
	lm, _, lc := trustLimiter(t, DefaultLimits(), clk)
	busyBlocks(t, lm, clk, 100)
	at := func(i int) netip.Prefix { return blockOf(netip.MustParseAddr(fmt.Sprintf("10.0.%d.1", i))) }

	save := func(budget int) (*limiter, int) {
		t.Helper()
		trustSaveBudget = budget
		path := filepath.Join(t.TempDir(), TrustFileName)
		lm.blocks.mu.Lock()
		lm.blocks.path, lm.blocks.dirty = path, true
		lm.blocks.mu.Unlock()
		lm.blocks.saveIfDue(clk.now(), true)
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() > int64(budget) {
			t.Fatalf("saved %d bytes, over the budget of %d", fi.Size(), budget)
		}
		lm2, _, _ := trustLimiter(t, DefaultLimits(), clk)
		n, err := lm2.blocks.load(path)
		if err != nil {
			t.Fatal(err)
		}
		return lm2, n
	}

	// Room for every block, but not every block's history.
	lm2, n := save(16 << 10)
	if n != 100 {
		t.Fatalf("%d blocks saved, want all 100 with the oldest trimmed", n)
	}
	if st := lm2.blocks.blocks[at(99)]; len(st.lockouts) != maxLockoutNotes || st.successes(clk.now()) != 1 {
		t.Fatalf("the most recently active block lost its history: %d lockouts", len(st.lockouts))
	}
	if st := lm2.blocks.blocks[at(0)]; len(st.lockouts) != 0 {
		t.Fatal("the least recently active block kept its history while newer ones lost theirs")
	}
	if len(lc.linesWith("the known address blocks did not all fit the trust file")) != 1 {
		t.Fatal("trimming was not logged")
	}

	// Not even room for every block: the least recently active are left out.
	lm2, n = save(4 << 10)
	if n == 0 || n == 100 {
		t.Fatalf("%d blocks saved in 4 KiB", n)
	}
	if lm2.blocks.blocks[at(99)] == nil || lm2.blocks.blocks[at(0)] != nil || lm2.blocks.blocks[at(100-n)] == nil {
		t.Fatal("the blocks left out were not the least recently active")
	}
}

// The file is compact, still reads the format written before, and a broker
// that knows only the core fields reads the new one without error.
func TestTrustFileFormats(t *testing.T) {
	clk := newFakeClock()
	path := filepath.Join(t.TempDir(), TrustFileName)
	lm, _, _ := trustLimiter(t, DefaultLimits(), clk)
	_, _ = lm.blocks.load(path)
	busyBlocks(t, lm, clk, 1)
	lm.blocks.saveIfDue(clk.now(), true)
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "\n ") || !strings.Contains(string(data), `"la":[`) || !strings.Contains(string(data), `"s":[`) {
		t.Fatalf("file not compact: %s", data)
	}
	// An older broker's view of the file: the core fields only.
	var older struct {
		Version int `json:"version"`
		Blocks  []struct {
			Block       string `json:"block"`
			Known       bool   `json:"known"`
			LastSuccess int64  `json:"last_success"`
			Lockouts    []struct {
				At     int64  `json:"at"`
				Source string `json:"source"`
			} `json:"lockouts"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(data, &older); err != nil || len(older.Blocks) != 1 || !older.Blocks[0].Known {
		t.Fatalf("an older broker reads %+v: %v", older, err)
	}

	// The format written before: lockouts and successes as lists of objects.
	h := unixHour(clk.now())
	prev := fmt.Sprintf(`{"version":1,"blocks":[{"block":"198.51.100.0/24","known":true,"known_since":%d,"last_success":%d,`+
		`"lockouts":[{"at":%d,"source":"198.51.100.7"},{"at":%d,"source":"198.51.100.8"}],`+
		`"successes":[{"hour":%d,"count":3},{"hour":%d,"count":4}]}]}`,
		clk.now().Unix(), clk.now().Unix(), clk.now().Unix(), clk.now().Unix(), h-1, h)
	if err := os.WriteFile(path, []byte(prev), 0o600); err != nil {
		t.Fatal(err)
	}
	lm2, _, _ := trustLimiter(t, DefaultLimits(), clk)
	if n, err := lm2.blocks.load(path); err != nil || n != 1 {
		t.Fatalf("loaded %d: %v", n, err)
	}
	st := lm2.blocks.blocks[netip.MustParsePrefix("198.51.100.0/24")]
	if len(st.lockouts) != 2 || st.successes(clk.now()) != 7 {
		t.Fatalf("the earlier format's history was lost: %d lockouts, %d successes", len(st.lockouts), st.successes(clk.now()))
	}
}
