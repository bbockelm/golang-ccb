package asn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/asn/asntest"
)

// The package's API as another program uses it: download once with Sync,
// find the files with PrefixFiles and OrgFiles, load them, and tell which
// downloaded file a table came from with Installed.

func fileSum(t *testing.T, p string) string {
	t.Helper()
	s := sha256.Sum256(readFile(t, p))
	return hex.EncodeToString(s[:])
}

// TestSyncAndInstalled: Sync downloads every dataset once, calls OnInstall,
// stamps the injected clock, and sends the program's own User-Agent; the
// files it installs load, and Installed and Status say which they are.
func TestSyncAndInstalled(t *testing.T) {
	f := newDLFixture(t)
	rel4 := f.caida.Publish("v4", 7, "routeviews-rv2-20261210-1200.pfx2as.gz", gz(t, asntest.PrefixData("v4", 20, 64500)), t0)
	f.caida.Publish("v6", 3, "routeviews-rv6-20261210-1200.pfx2as.gz", gz(t, asntest.PrefixData("v6", 5, 64501)), t0)
	f.caida.SetOrg(gz(t, orgTestData), t0.Add(-time.Hour))
	clock := t0.Add(3 * time.Hour)
	var installs atomic.Int32
	d := NewDownloader(f.cfg(), Options{Product: "htcondor-auditd", ProductURL: "https://example.org/auditd",
		Logger: slog.New(f.lc), Now: func() time.Time { return clock }, RandN: maxRand,
		OnInstall: func() { installs.Add(1) }})
	if err := d.Sync(context.Background()); err != nil {
		t.Fatalf("Sync: %v; %q", err, f.lc.lines)
	}
	if installs.Load() != 2 {
		t.Errorf("OnInstall called %d times; want once per job", installs.Load())
	}
	for _, r := range f.caida.Requests() {
		if r.UserAgent != "htcondor-auditd (+https://example.org/auditd)" {
			t.Errorf("User-Agent %q", r.UserAgent)
		}
	}
	st := d.Status()
	for _, job := range []string{JobPrefixes, JobOrgs} {
		if js := st.Jobs[job]; !js.LastSuccess.Equal(clock) || js.Failures != 0 || !js.Next.After(clock.Add(12*time.Hour)) {
			t.Errorf("%s: %+v; want a success at the injected time and the next check half an interval on", job, js)
		}
	}

	checkInstalledFiles(t, f.dir, filepath.Base(rel4), st, clock)
}

// checkInstalledFiles loads what TestSyncAndInstalled installed in dir, as
// another program would, and checks that Installed and Status name it.
func checkInstalledFiles(t *testing.T, dir, source4 string, st Status, clock time.Time) {
	t.Helper()
	primary, fallback := PrefixFiles(dir)
	if want := []string{filepath.Join(dir, "pfx2as-v4.gz"), filepath.Join(dir, "pfx2as-v6.gz")}; !slices.Equal(primary, want) || fallback != nil {
		t.Fatalf("PrefixFiles %q %q; want %q and no fallback", primary, fallback, want)
	}
	orgs, orgFallback := OrgFiles(dir)
	if len(orgs) != 1 || orgFallback != nil {
		t.Fatalf("OrgFiles %q %q", orgs, orgFallback)
	}
	var l Loader
	tbl, err := l.Load(primary)
	if err != nil {
		t.Fatal(err)
	}
	if got := tbl.Origins(netip.MustParseAddr("10.0.0.1")); !slices.Equal(got, []uint32{64500}) {
		t.Errorf("origins %v", got)
	}
	inst, err := Installed(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i, ds := range []string{DatasetV4, DatasetV6} {
		file := tbl.Info().Files[i]
		if file.SHA256 != fileSum(t, file.Path) || inst[ds].SHA256 != file.SHA256 || st.Files[ds] != inst[ds] {
			t.Errorf("%s: table file %+v, installed %+v, status %+v", ds, file, inst[ds], st.Files[ds])
		}
	}
	if v4 := inst[DatasetV4]; v4.Source != source4 || v4.Seq != 7 || !v4.Generated.Equal(t0) {
		t.Errorf("v4 installed %+v", v4)
	}
	var ol OrgLoader
	ol.Now = func() time.Time { return clock }
	ot, fresh, errs := ol.Load(orgs)
	if ot == nil || !fresh || len(errs) != 0 {
		t.Fatalf("org load: %v %v", fresh, errs)
	}
	if oi := ot.Info(); oi.File.SHA256 != inst[DatasetOrg].SHA256 || !oi.LoadedAt.Equal(clock) ||
		!inst[DatasetOrg].Generated.Equal(t0.Add(-time.Hour)) || inst[DatasetOrg].Source != asntest.LatestOrg {
		t.Errorf("org info %+v, installed %+v", oi, inst[DatasetOrg])
	}
	if _, fresh, _ := ol.Load(orgs); fresh {
		t.Error("an unchanged file loaded as fresh")
	}
	ol.Reset()
	if _, fresh, _ := ol.Load(orgs); !fresh {
		t.Error("a load after Reset was not fresh")
	}

	// A file replaced by hand is still described; its SHA-256 tells.
	writeDataFile(t, primary[0], []byte("192.0.2.0\t24\t64999\n"), t0)
	inst, _ = Installed(dir)
	if inst[DatasetV4].SHA256 == fileSum(t, primary[0]) {
		t.Error("a hand-replaced file matches the installed SHA-256")
	}
}

// TestSyncReportsFailures: with no network Sync returns both jobs' errors,
// and records the failures as a scheduled attempt would.
func TestSyncReportsFailures(t *testing.T) {
	f := newDLFixture(t)
	net := &failTransport{}
	d := NewDownloader(f.cfg(), Options{Client: &http.Client{Transport: net}, Logger: slog.New(f.lc), RandN: maxRand})
	err := d.Sync(context.Background())
	if err == nil || !strings.Contains(err.Error(), asnDescribePrefixes) || !strings.Contains(err.Error(), asnDescribeOrgs) {
		t.Fatalf("Sync: %v; want both jobs' errors", err)
	}
	for _, job := range []string{JobPrefixes, JobOrgs} {
		if st := d.Status().Jobs[job]; st.Failures != 1 || !st.LastSuccess.IsZero() {
			t.Errorf("%s: %+v", job, st)
		}
	}
	if _, err := Installed(f.dir); err != nil {
		t.Errorf("Installed after a failure: %v", err)
	}
	if inst, err := Installed(filepath.Join(t.TempDir(), "none")); err != nil || len(inst) != 0 {
		t.Errorf("Installed of an empty directory: %v %v", inst, err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, asnStateFile), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Installed(f.dir); err == nil {
		t.Error("Installed read a damaged state file")
	}
}

// TestOriginSetIndex: the index API agrees with Origins, and a nil table
// has only the empty set.
func TestOriginSetIndex(t *testing.T) {
	tbl := parseTable(t, "192.0.2.0\t24\t64500\n192.0.2.128\t25\t64501_64502\n2001:db8::\t32\t64500\n")
	if n := tbl.OriginSets(); n != 3 {
		t.Fatalf("OriginSets %d; want the empty set and two", n)
	}
	for _, a := range []string{"192.0.2.1", "192.0.2.200", "2001:db8::1", "198.51.100.1", "::ffff:192.0.2.1"} {
		addr := netip.MustParseAddr(a)
		i := tbl.OriginSetOf(addr)
		if int(i) >= tbl.OriginSets() || !slices.Equal(tbl.OriginSet(i), tbl.Origins(addr)) {
			t.Errorf("%s: set %d is %v, Origins %v", a, i, tbl.OriginSet(i), tbl.Origins(addr))
		}
	}
	if tbl.OriginSetOf(netip.MustParseAddr("198.51.100.1")) != 0 || tbl.OriginSet(0) != nil {
		t.Error("an address no prefix covers is not in the empty set 0")
	}
	var none *Table
	if none.OriginSets() != 1 || none.OriginSet(0) != nil || none.OriginSetOf(netip.MustParseAddr("192.0.2.1")) != 0 {
		t.Error("a nil table has more than the empty set")
	}
}
