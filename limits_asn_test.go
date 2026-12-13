package ccbserver

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// asnTestData is a prefix-to-AS table for the class tests.
const asnTestData = "" +
	"192.0.2.0\t24\t64500\n" + // also a CIDR class's network
	"198.51.100.0\t24\t64500\n" +
	"203.0.113.0\t24\t64502_64500\n" + // in two classes' ASNs
	"203.0.113.128\t25\t64503\n" + // in no class
	"2001:db8::\t32\t64502\n"

func asnLimits(t *testing.T, data string, classes ...NetworkClass) Limits {
	t.Helper()
	l := DefaultLimits()
	l.Classes = classes
	l.ASNTable = parseTable(t, data)
	return l
}

// TestClassifyByASN: a source in no CIDR class is classified by its origin
// ASNs; a CIDR class, however broad, wins over them; an origin set in two
// classes goes to the one listed first.
func TestClassifyByASN(t *testing.T) {
	campus := NetworkClass{Name: "CAMPUS", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	pool := NetworkClass{Name: "POOL", ASNs: []uint32{64500, 64501}}
	other := NetworkClass{Name: "OTHER", ASNs: []uint32{64502}}
	for _, c := range []struct {
		name    string
		classes []NetworkClass
		want    map[string]string
	}{
		{"pool first", []NetworkClass{campus, pool, other}, map[string]string{
			"192.0.2.1":     "CAMPUS", // a CIDR match beats AS64500
			"198.51.100.1":  "POOL",
			"203.0.113.1":   "POOL", // 64502_64500: POOL is listed first
			"203.0.113.200": defaultClassName,
			"2001:db8::1":   "OTHER",
			"2001:db9::1":   defaultClassName,
			"127.0.0.1":     defaultClassName,
		}},
		{"other first", []NetworkClass{other, pool, campus}, map[string]string{
			"192.0.2.1":    "CAMPUS",
			"198.51.100.1": "POOL",
			"203.0.113.1":  "OTHER",
		}},
		{"catch-all CIDR class", []NetworkClass{pool,
			{Name: "WORLD", Networks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}}, map[string]string{
			"198.51.100.1": "WORLD", // any CIDR match beats any ASN match
			"2001:db8::1":  defaultClassName,
		}},
		{"networks and ASNs in one class", []NetworkClass{
			{Name: "SITE", Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, ASNs: []uint32{64502}}}, map[string]string{
			"10.1.2.3":     "SITE",
			"2001:db8::1":  "SITE",
			"198.51.100.1": defaultClassName,
		}},
	} {
		p, err := compilePolicy(asnLimits(t, asnTestData, c.classes...))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for addr, want := range c.want {
			if got := p.classify(netip.MustParseAddr(addr)).name; got != want {
				t.Errorf("%s: classify(%s) = %s, want %s", c.name, addr, got, want)
			}
		}
	}
}

// TestASNClassValidation: an AS in two classes, ASNs with nothing to match
// them against, and a class with neither networks nor ASNs are refused.
func TestASNClassValidation(t *testing.T) {
	tbl := parseTable(t, asnTestData)
	for name, l := range map[string]Limits{
		"AS in two classes": {ASNTable: tbl, Classes: []NetworkClass{
			{Name: "A", ASNs: []uint32{64500, 64501}}, {Name: "B", ASNs: []uint32{64501}}}},
		"no data":       {Classes: []NetworkClass{{Name: "A", ASNs: []uint32{64500}}}},
		"AS0":           {ASNTable: tbl, Classes: []NetworkClass{{Name: "A", ASNs: []uint32{0}}}},
		"empty class":   {ASNTable: tbl, Classes: []NetworkClass{{Name: "A"}}},
		"files no load": {ASNFiles: []string{"/nonexistent"}, Classes: []NetworkClass{{Name: "A", ASNs: []uint32{64500}}}},
	} {
		if _, err := compilePolicy(l); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// One class may list an AS twice.
	if _, err := compilePolicy(Limits{ASNTable: tbl, Classes: []NetworkClass{{Name: "A", ASNs: []uint32{64500, 64500}}}}); err != nil {
		t.Error(err)
	}
}

func TestLimitsFromConfigASN(t *testing.T) {
	got, err := LimitsFromConfig(mapConfig(map[string]string{
		"CCB_LIMIT_ASN_FILES":              "/var/lib/condor/v4.pfx2as.gz, /var/lib/condor/v6.pfx2as.gz",
		"CCB_LIMIT_CLASSES":                "POOL CAMPUS",
		"CCB_LIMIT_POOL_ASNS":              "AS64500, as64501 64502",
		"CCB_LIMIT_POOL_CONNECT_RATE":      "100",
		"CCB_LIMIT_CAMPUS_NETWORKS":        "192.0.2.0/24",
		"CCB_LIMIT_CAMPUS_ASNS":            "64510",
		"CCB_LIMIT_CONNECT_CLASS_RATE":     "200",
		"CCB_LIMIT_REGISTER_CLASS_RATE":    "10",
		"CCB_LIMIT_MAX_REGISTRATIONS":      "50",
		"CCB_LIMIT_POOL_MAX_REGISTRATIONS": "0",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.ASNFiles, []string{"/var/lib/condor/v4.pfx2as.gz", "/var/lib/condor/v6.pfx2as.gz"}) {
		t.Errorf("ASN files %q", got.ASNFiles)
	}
	if len(got.Classes) != 2 || !reflect.DeepEqual(got.Classes[0].ASNs, []uint32{64500, 64501, 64502}) ||
		got.Classes[0].Networks != nil || !reflect.DeepEqual(got.Classes[1].ASNs, []uint32{64510}) ||
		len(got.Classes[1].Networks) != 1 {
		t.Fatalf("classes %+v", got.Classes)
	}
	if got.Classes[0].Limits.Connect.PerSecond != 100 || got.Classes[0].Limits.MaxRegistrations != 0 ||
		got.Default.ConnectClass.PerSecond != 200 {
		t.Errorf("class knobs not applied: %+v", got.Classes[0].Limits)
	}
	if got.ASNTable != nil {
		t.Error("LimitsFromConfig read the files")
	}
	lines := strings.Join(got.Describe(), "\n")
	if !strings.Contains(lines, "POOL (AS64500,AS64501,AS64502)") || !strings.Contains(lines, "CAMPUS (192.0.2.0/24,AS64510)") {
		t.Errorf("Describe does not list the ASNs:\n%s", lines)
	}
}

func TestLimitsFromConfigASNRejects(t *testing.T) {
	for name, cfg := range map[string]map[string]string{
		"ASNS without files": {"CCB_LIMIT_CLASSES": "POOL", "CCB_LIMIT_POOL_ASNS": "64500"},
		"neither":            {"CCB_LIMIT_ASN_FILES": "/x", "CCB_LIMIT_CLASSES": "POOL"},
		"bad ASN":            {"CCB_LIMIT_ASN_FILES": "/x", "CCB_LIMIT_CLASSES": "POOL", "CCB_LIMIT_POOL_ASNS": "AS64500 ASX"},
		"AS0":                {"CCB_LIMIT_ASN_FILES": "/x", "CCB_LIMIT_CLASSES": "POOL", "CCB_LIMIT_POOL_ASNS": "AS0"},
		"empty":              {"CCB_LIMIT_ASN_FILES": "/x", "CCB_LIMIT_CLASSES": "POOL", "CCB_LIMIT_POOL_ASNS": " , "},
		"AS in two classes": {"CCB_LIMIT_ASN_FILES": "/x", "CCB_LIMIT_CLASSES": "A B",
			"CCB_LIMIT_A_ASNS": "64500 64501", "CCB_LIMIT_B_ASNS": "AS64501"},
	} {
		_, err := LimitsFromConfig(mapConfig(cfg))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if name == "ASNS without files" && (!strings.Contains(err.Error(), knobASNFiles) || !strings.Contains(err.Error(), "CCB_LIMIT_POOL_ASNS")) {
			t.Errorf("%s: error %q does not name %s", name, err, knobASNFiles)
		}
	}
	// Files alone, with no class using them, are fine: the lockout records
	// still name the sources' ASNs.
	if _, err := LimitsFromConfig(mapConfig(map[string]string{"CCB_LIMIT_ASN_FILES": "/x"})); err != nil {
		t.Error(err)
	}
}

// asnServer is a Server that is never served, for SetLimits tests.
func asnServer(t *testing.T, l Limits) (*Server, *logCatcher, error) {
	t.Helper()
	lc := &logCatcher{}
	srv, err := New(Config{PublicAddress: "127.0.0.1:9618", Security: plaintextSec(), Limits: l, Logger: slog.New(lc)})
	return srv, lc, err
}

func (l *logCatcher) linesWith(msg string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range l.lines {
		if strings.HasPrefix(line, msg) {
			out = append(out, line)
		}
	}
	return out
}

// TestServerLoadsAndReloadsASNFiles: the Server loads ASNFiles, reloads them
// on SetLimits only when they changed, keeps the old table when a reload
// fails, and refuses to start when the first load fails.
func TestServerLoadsAndReloadsASNFiles(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "pfx2as.gz")
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	l := DefaultLimits()
	l.ASNFiles = []string{file}
	l.Classes = []NetworkClass{{Name: "POOL", ASNs: []uint32{64500}}}

	if _, _, err := asnServer(t, l); err == nil {
		t.Fatal("a broker started without its prefix-to-AS data")
	}

	writeDataFile(t, file, gz(t, "198.51.100.0\t24\t64500\n"), t0)
	srv, lc, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}
	classOf := func(a string) string { return srv.limits.policy().classify(netip.MustParseAddr(a)).name }
	first := srv.Limits().ASNTable
	if first == nil || classOf("198.51.100.1") != "POOL" || classOf("203.0.113.1") != defaultClassName {
		t.Fatal("the table was not loaded")
	}
	if n := len(lc.linesWith("prefix-to-AS data loaded")); n != 1 {
		t.Errorf("%d load log lines, want 1", n)
	}

	if err := srv.SetLimits(l); err != nil || srv.Limits().ASNTable != first {
		t.Errorf("an unchanged file was reloaded (%v)", err)
	}

	writeDataFile(t, file, gz(t, "198.51.100.0\t24\t64501\n203.0.113.0\t24\t64500\n"), t0.Add(time.Hour))
	if err := srv.SetLimits(l); err != nil {
		t.Fatal(err)
	}
	second := srv.Limits().ASNTable
	if second == first || classOf("198.51.100.1") != defaultClassName || classOf("203.0.113.1") != "POOL" {
		t.Fatal("a changed file was not applied")
	}

	// A broken file: the old table stays, the rest of the policy applies.
	writeDataFile(t, file, []byte("<html>not found</html>\n"), t0.Add(2*time.Hour))
	next := l
	next.Default.Connect = Rate{PerSecond: 7}
	if err := srv.SetLimits(next); err != nil {
		t.Fatalf("a failed reload refused the whole policy: %v", err)
	}
	if srv.Limits().ASNTable != second || srv.Limits().Default.Connect.PerSecond != 7 {
		t.Error("a failed reload did not keep the old table and apply the rest")
	}
	if len(lc.linesWith("prefix-to-AS data not reloaded")) != 1 {
		t.Errorf("a failed reload was not logged: %q", lc.lines)
	}
	ad := statsAd(srv)
	if adInt(t, ad, "CCBASNTableLoadFailures") != 1 || adInt(t, ad, "CCBASNTablePrefixesV4") != 2 ||
		adInt(t, ad, "CCBASNTableDataTime") != t0.Add(time.Hour).Unix() {
		t.Errorf("stats ad %s", ad)
	}
}

// TestASNTableStatsAndSkippedLines: the ad describes the table; skipped
// lines are counted and logged with examples.
func TestASNTableStatsAndSkippedLines(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pfx2as")
	writeDataFile(t, file, []byte("192.0.2.0\t24\t64500\nbogus line\n2001:db8::\t32\t64501\n"), time.Unix(1_700_000_000, 0))
	l := DefaultLimits()
	l.ASNFiles = []string{file}
	srv, lc, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}
	ad := statsAd(srv)
	for name, want := range map[string]int64{
		"CCBASNTablePrefixesV4": 1, "CCBASNTablePrefixesV6": 1, "CCBASNTableSkippedLines": 1,
		"CCBASNTableDataTime": 1_700_000_000, "CCBASNTableLoadFailures": 0,
	} {
		if got := adInt(t, ad, name); got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
	if adInt(t, ad, "CCBASNTableLoadTime") <= 0 {
		t.Error("no load time")
	}
	if w := lc.linesWith("prefix-to-AS lines skipped"); len(w) != 1 || !strings.Contains(w[0], file+":2:") {
		t.Errorf("skipped-line warning %q", w)
	}
	// No table, no attributes.
	plain, _, err := asnServer(t, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := statsAd(plain).Lookup("CCBASNTablePrefixesV4"); ok {
		t.Error("a broker with no table published table statistics")
	}
}

// TestLockoutRecordsNameTheASN: the lockout log lines and journal records
// carry the source's origin ASNs.
func TestLockoutRecordsNameTheASN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		l.ASNTable = parseTable(t, "203.0.113.0\t24\t64502_64500\n")
		lm, j, lc := newRepLimiter(t, l)
		feed(lm, authFail("203.0.113.1"), 30)
		feed(lm, authFail("198.51.100.1"), 30) // in no prefix
		starts := j.of(recordLockoutStart)
		if len(starts) != 2 {
			t.Fatalf("%d start records", len(starts))
		}
		for _, s := range starts {
			got, has := s.Details["ASNs"]
			switch s.Peer {
			case "203.0.113.1":
				if !reflect.DeepEqual(got, []any{int64(64500), int64(64502)}) {
					t.Errorf("start record ASNs = %#v", got)
				}
			default:
				if has {
					t.Errorf("a source in no prefix has ASNs %#v", got)
				}
			}
		}
		if w := lc.linesWith("source locked out"); len(w) != 2 || !strings.Contains(strings.Join(w, "\n"), "asn=AS64500,AS64502") {
			t.Errorf("log lines %q", w)
		}

		time.Sleep(time.Hour)
		lm.rep.sweep(time.Now())
		for _, e := range j.of(recordLockoutEnd) {
			if e.Peer == "203.0.113.1" && !reflect.DeepEqual(e.Details["ASNs"], []any{int64(64500), int64(64502)}) {
				t.Errorf("end record ASNs = %#v", e.Details["ASNs"])
			}
		}
		if w := lc.linesWith("source lockout ended"); len(w) != 2 || !strings.Contains(strings.Join(w, "\n"), "asn=AS64500,AS64502") {
			t.Errorf("end log lines %q", w)
		}

		// Vouched.
		defer lm.rep.registered(ep("203.0.113.9"))()
		feed(lm, authFail("203.0.113.9"), 30)
		v := j.of(recordLockoutVouched)
		if len(v) != 1 || !reflect.DeepEqual(v[0].Details["ASNs"], []any{int64(64500), int64(64502)}) {
			t.Errorf("vouched records %+v", v)
		}
	})
}

// TestASNReloadMovesLockouts: a reload that moves a source into another
// class does what a reconfig that changes networks does. The lockout moves
// to the source's new class, or lifts if that class has the track off, and
// the source is judged by its new class from then on.
func TestASNReloadMovesLockouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := lockoutLimits(BanEnforce)
		noAuth := l.Default
		noAuth.AuthLockout.Enabled = false
		l.Classes = []NetworkClass{
			{Name: "POOL", ASNs: []uint32{64500}, Limits: l.Default},
			{Name: "TRUSTED", ASNs: []uint32{64501}, Limits: noAuth},
		}
		l.ASNTable = parseTable(t, "203.0.113.0\t24\t64999\n198.51.100.0\t24\t64999\n")
		lm, j, _ := newRepLimiter(t, l)
		feed(lm, authFail("203.0.113.1"), 30)
		feed(lm, authFail("198.51.100.1"), 30)
		if admitted(lm, "203.0.113.1") || admitted(lm, "198.51.100.1") {
			t.Fatal("setup: not locked out")
		}

		next := l
		next.ASNTable = parseTable(t, "203.0.113.0\t24\t64500\n198.51.100.0\t24\t64501\n")
		p, err := compilePolicy(next)
		if err != nil {
			t.Fatal(err)
		}
		lm.setPolicy(p)

		if admitted(lm, "203.0.113.1") {
			t.Error("the lockout did not follow its source into POOL")
		}
		if !admitted(lm, "198.51.100.1") {
			t.Error("a lockout in a class with the track now off was kept")
		}
		// The records name the ASNs from the table each lockout started
		// under, not the one in force when it ended.
		lifted := j.of(recordLockoutLifted)
		if len(lifted) != 1 || lifted[0].Peer != "198.51.100.1" || lifted[0].Details["Cause"] != "track_off" ||
			lifted[0].Details["Class"] != defaultClassName ||
			!reflect.DeepEqual(lifted[0].Details["ASNs"], []any{int64(64999)}) {
			t.Errorf("lifted records %+v", lifted)
		}
		time.Sleep(time.Hour)
		lm.rep.sweep(time.Now())
		ends := j.of(recordLockoutEnd)
		if len(ends) != 1 || ends[0].Details["Class"] != "POOL" ||
			!reflect.DeepEqual(ends[0].Details["ASNs"], []any{int64(64999)}) {
			t.Errorf("end records %+v", ends)
		}
		// From now on TRUSTED's settings apply to it.
		feed(lm, authFail("198.51.100.1"), 100)
		if !admitted(lm, "198.51.100.1") {
			t.Error("a source in a class with the auth track off was locked out")
		}
	})
}

// TestClassifyDuringReload runs the accept path and classification while
// the table is reloaded underneath them; run it with -race.
func TestClassifyDuringReload(t *testing.T) {
	dir := t.TempDir()
	files := []string{filepath.Join(dir, "a"), filepath.Join(dir, "b")}
	writeDataFile(t, files[0], []byte("198.51.100.0\t24\t64500\n"), time.Unix(1, 0))
	writeDataFile(t, files[1], []byte("198.51.100.0\t24\t64501\n"), time.Unix(1, 0))
	l := lockoutLimits(BanEnforce)
	l.Classes = []NetworkClass{{Name: "A", ASNs: []uint32{64500}, Limits: l.Default}, {Name: "B", ASNs: []uint32{64501}, Limits: l.Default}}
	l.ASNFiles = files[:1]
	srv, _, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	seen := make([]map[string]bool, 4)
	for g := range seen {
		seen[g] = map[string]bool{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				a := netip.MustParseAddr("198.51.100.7")
				seen[g][srv.limits.policy().classify(a).name] = true
				if rel, err := srv.limits.admitConn(connFrom("198.51.100.7")); err == nil && rel != nil {
					rel()
				}
				srv.limits.rep.observe(t.Context(), srv.limits, authFail("198.51.100.7"))
				_ = srv.limits.rep.lockoutCount()
				_ = statsAd(srv)
			}
		}()
	}
	for i := range 40 {
		next := l
		next.ASNFiles = files[i%2 : i%2+1]
		if err := srv.SetLimits(next); err != nil {
			t.Error(err)
		}
	}
	stop.Store(true)
	wg.Wait()
	for g, s := range seen {
		for name := range s {
			if name != "A" && name != "B" {
				t.Errorf("goroutine %d saw class %s", g, name)
			}
		}
	}
}

// TestASNFilesKnobIsDocumented guards the knob names against renames that
// leave the documentation behind.
func TestASNFilesKnobIsDocumented(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("docs", "RATE_LIMITS.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{knobASNFiles, "CCB_LIMIT_<CLASS>_ASNS", "app.ccb.lockout.start", "CCBASNTableDataTime"} {
		if !strings.Contains(string(body), k) {
			t.Errorf("RATE_LIMITS.md does not mention %s", k)
		}
	}
}

// TestASNFallbackIgnoresRemovedFiles: a reconfig that drops the ASN files
// drops the table with them. A later reconfig whose files cannot be loaded
// has no table in force to keep, so it fails, rather than bringing back the
// table of files no longer configured.
func TestASNFallbackIgnoresRemovedFiles(t *testing.T) {
	dir := t.TempDir()
	oldFile := filepath.Join(dir, "old.pfx2as")
	writeDataFile(t, oldFile, []byte("198.51.100.0\t24\t64500\n"), time.Unix(1_700_000_000, 0))
	l := DefaultLimits()
	l.ASNFiles = []string{oldFile}
	l.Classes = []NetworkClass{{Name: "POOL", ASNs: []uint32{64500}}}
	srv, _, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}

	if err := srv.SetLimits(DefaultLimits()); err != nil {
		t.Fatal(err)
	}
	if srv.Limits().ASNTable != nil || srv.asn.Table() != nil {
		t.Fatal("the table outlived the files")
	}

	next := DefaultLimits()
	next.ASNFiles = []string{filepath.Join(dir, "new.pfx2as")}
	next.Classes = []NetworkClass{{Name: "POOL", ASNs: []uint32{64500}}}
	next.Default.Connect = Rate{PerSecond: 7}
	err = srv.SetLimits(next)
	if err == nil {
		t.Fatalf("installed the table from %v, no longer configured", srv.Limits().ASNTable.Info().Files)
	}
	if !strings.Contains(err.Error(), "new.pfx2as") {
		t.Errorf("the error does not say which file failed: %v", err)
	}
	if got := srv.Limits(); got.ASNTable != nil || len(got.Classes) != 0 || got.Default.Connect.PerSecond == 7 {
		t.Error("a refused reconfig changed the policy in force")
	}
}

// A reconfig without files that is refused for another reason leaves the
// loader as it was: the files in force are not reread at the next reconfig.
func TestRefusedReconfigKeepsTheLoader(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.pfx2as")
	writeDataFile(t, file, []byte("198.51.100.0\t24\t64500\n"), time.Unix(1_700_000_000, 0))
	l := DefaultLimits()
	l.ASNFiles = []string{file}
	l.Classes = []NetworkClass{{Name: "POOL", ASNs: []uint32{64500}}}
	srv, _, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}
	bad := DefaultLimits()
	bad.Classes = []NetworkClass{{Name: "EMPTY"}} // neither networks nor ASNs
	if err := srv.SetLimits(bad); err == nil {
		t.Fatal("a class with neither networks nor ASNs was accepted")
	}
	if srv.asn.Table() == nil || srv.Limits().ASNTable == nil {
		t.Fatal("a refused reconfig emptied the loader or the policy's table")
	}
}

// TestASNFilesWithoutClassNeverBlock: with no class listing ASNs, files
// that cannot be loaded are logged and counted, and the broker starts, or
// the reconfig applies, without a table.
func TestASNFilesWithoutClassNeverBlock(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.pfx2as")
	l := DefaultLimits()
	l.ASNFiles = []string{missing}
	srv, lc, err := asnServer(t, l)
	if err != nil {
		t.Fatalf("a broker with no ASN class did not start without its file: %v", err)
	}
	if srv.Limits().ASNTable != nil || len(lc.linesWith("prefix-to-AS data not loaded; running without it")) != 1 {
		t.Errorf("startup: table %v, log %q", srv.Limits().ASNTable, lc.lines)
	}
	ad := statsAd(srv)
	if adInt(t, ad, "CCBASNTableLoadFailures") != 1 {
		t.Errorf("the failure was not counted: %s", ad)
	}
	if _, ok := ad.Lookup("CCBASNTablePrefixesV4"); ok {
		t.Error("table attributes published with no table")
	}

	plain, _, err := asnServer(t, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	l.Default.Connect = Rate{PerSecond: 7}
	if err := plain.SetLimits(l); err != nil {
		t.Fatalf("a reconfig adding a missing file no class uses was refused: %v", err)
	}
	if plain.Limits().Default.Connect.PerSecond != 7 {
		t.Error("the rest of the reconfig was not applied")
	}

	// An ASN class still needs its table.
	l.Classes = []NetworkClass{{Name: "POOL", ASNs: []uint32{64500}}}
	if _, _, err := asnServer(t, l); err == nil {
		t.Error("a broker with an ASN class started without its table")
	}
}

// TestASNReportFollowsThePolicy: a load is logged and a failure counted only
// when the policy that uses it is installed.
func TestASNReportFollowsThePolicy(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	writeDataFile(t, file, []byte("198.51.100.0\t24\t64500\n"), time.Unix(1, 0))
	l := DefaultLimits()
	l.ASNFiles = []string{file}
	srv, lc, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}
	bad := l
	bad.Default.Connect = Rate{PerSecond: -1}

	writeDataFile(t, file, []byte("198.51.100.0\t24\t64501\n"), time.Unix(2, 0))
	if err := srv.SetLimits(bad); err == nil {
		t.Fatal("an invalid policy was accepted")
	}
	if n := len(lc.linesWith("prefix-to-AS data loaded")); n != 1 {
		t.Errorf("%d load lines after a refused reconfig, want only the startup one", n)
	}
	// The next good reconfig installs the new table, and says so.
	if err := srv.SetLimits(l); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(srv.Limits().ASNTable.Origins(netip.MustParseAddr("198.51.100.1")), []uint32{64501}) ||
		len(lc.linesWith("prefix-to-AS data loaded")) != 2 {
		t.Error("the table loaded for a refused reconfig was not installed and logged by the next one")
	}

	writeDataFile(t, file, nil, time.Unix(3, 0))
	if err := srv.SetLimits(bad); err == nil {
		t.Fatal("an invalid policy was accepted")
	}
	if got := adInt(t, statsAd(srv), "CCBASNTableLoadFailures"); got != 0 {
		t.Errorf("a failed load in a refused reconfig was counted (%d)", got)
	}
	if len(lc.linesWith("prefix-to-AS data not reloaded")) != 0 {
		t.Error("a failed load in a refused reconfig was logged as keeping the table")
	}
}

// TestDocumentedASNExample: the example configuration in RATE_LIMITS.md
// loads, and leaves POOL without the class-wide limits it sets for DEFAULT.
func TestDocumentedASNExample(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("docs", "RATE_LIMITS.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(body)
	sec := doc[strings.Index(doc, "## Classes by ASN"):]
	sec = sec[strings.Index(sec, "### Configuration"):]
	block := sec[strings.Index(sec, "```\n")+4:]
	block = block[:strings.Index(block, "```")]
	// The example relies on the download: put a file where it keeps one.
	dir := t.TempDir()
	file := asnStore{dir: dir}.current(asnSetV4)
	writeDataFile(t, file, []byte("192.0.2.0\t24\t64496\n"), time.Unix(1_700_000_000, 0))
	cfg := map[string]string{"SPOOL": "/nonexistent", knobASNDownloadDir: dir}
	for _, line := range strings.Split(block, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		cfg[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	if cfg[knobASNFiles] != "" {
		t.Fatalf("the example names %s; it should rely on the download:\n%s", knobASNFiles, block)
	}
	l, err := LimitsFromConfig(mapConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if !l.ASNDownload.Prefixes || l.ASNDownload.Dir != dir {
		t.Fatalf("the example does not download: %+v", l.ASNDownload)
	}
	srv, _, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}
	p := srv.limits.policy()
	pool := p.classify(netip.MustParseAddr("192.0.2.1"))
	if pool.name != "POOL" || p.classify(netip.MustParseAddr("198.51.100.1")).name != defaultClassName {
		t.Fatal("the example does not classify by ASN")
	}
	def := p.def.lim
	if !def.ConnectClass.Limited() || !def.RegisterClass.Limited() || def.MaxRegistrationsClass == 0 || def.MaxSplicesClass == 0 {
		t.Errorf("the example sets no class-wide limits for DEFAULT: %+v", def)
	}
	if pool.lim.ConnectClass.Limited() || pool.lim.RegisterClass.Limited() || pool.lim.MaxRegistrationsClass != 0 ||
		pool.lim.MaxSplicesClass != 0 {
		t.Errorf("the example leaves POOL with DEFAULT's class-wide limits: %+v", pool.lim)
	}
}

// TestASNFailedLoadKeepsTheTableInForce: a failed load keeps the table of
// the policy in force, not a newer one loaded for a reconfig that was then
// refused.
func TestASNFailedLoadKeepsTheTableInForce(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	writeDataFile(t, file, []byte("198.51.100.0\t24\t64500\n"), time.Unix(1, 0))
	l := DefaultLimits()
	l.ASNFiles = []string{file}
	l.Classes = []NetworkClass{{Name: "POOL", ASNs: []uint32{64500}}}
	srv, lc, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}
	inForce := srv.Limits().ASNTable

	writeDataFile(t, file, []byte("198.51.100.0\t24\t64501\n"), time.Unix(2, 0))
	bad := l
	bad.Default.Connect = Rate{PerSecond: -1}
	if err := srv.SetLimits(bad); err == nil {
		t.Fatal("an invalid policy was accepted")
	}
	writeDataFile(t, file, []byte("garbage\n"), time.Unix(3, 0))
	if err := srv.SetLimits(l); err != nil {
		t.Fatal(err)
	}
	if srv.Limits().ASNTable != inForce {
		t.Error("a failed load installed a table that was never in force")
	}
	if w := lc.linesWith("prefix-to-AS data not reloaded"); len(w) != 1 || !strings.Contains(w[0], "kept_files="+file) {
		t.Errorf("the kept table's files were not logged: %q", w)
	}
}
