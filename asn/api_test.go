package asn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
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
	if err := d.Sync(context.Background(), SyncOptions{}); err != nil {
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
		if file.SHA256 != fileSum(t, file.Path) || inst[ds].SHA256 != file.SHA256 || !reflect.DeepEqual(st.Files[ds], inst[ds]) {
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
	err := d.Sync(context.Background(), SyncOptions{})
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
	if n := tbl.OriginSets(); n != 2 || n != tbl.Info().OriginSets {
		t.Fatalf("OriginSets %d, Info().OriginSets %d; want two", n, tbl.Info().OriginSets)
	}
	for _, a := range []string{"192.0.2.1", "192.0.2.200", "2001:db8::1", "198.51.100.1", "::ffff:192.0.2.1"} {
		addr := netip.MustParseAddr(a)
		i := tbl.OriginSetOf(addr)
		if int(i) > tbl.OriginSets() || !slices.Equal(tbl.OriginSet(i), tbl.Origins(addr)) {
			t.Errorf("%s: set %d is %v, Origins %v", a, i, tbl.OriginSet(i), tbl.Origins(addr))
		}
	}
	if tbl.OriginSetOf(netip.MustParseAddr("198.51.100.1")) != 0 || tbl.OriginSet(0) != nil {
		t.Error("an address no prefix covers is not in the empty set 0")
	}
	if tbl.OriginSet(3) != nil || tbl.OriginSet(1<<31) != nil {
		t.Error("an index past OriginSets is a set")
	}
	var none *Table
	if none.OriginSets() != 0 || none.OriginSet(0) != nil || none.OriginSetOf(netip.MustParseAddr("192.0.2.1")) != 0 {
		t.Error("a nil table has more than the empty set")
	}
}

// TestOptionsUserAgentAndClient: a product with no URL sends none (not
// this package's), a caller's client still refuses a redirect from https to
// http, and Status names the directory.
func TestOptionsUserAgentAndClient(t *testing.T) {
	if ua := userAgent("prog", "", ""); ua != "prog" {
		t.Errorf("User-Agent %q; want the product alone", ua)
	}
	f := newDLFixture(t)
	called := false
	own := &http.Client{Transport: &failTransport{}, CheckRedirect: func(*http.Request, []*http.Request) error {
		called = true
		return nil
	}}
	d := NewDownloader(f.cfg(), Options{Product: "prog", Client: own})
	if own.CheckRedirect == nil || d.client == own {
		t.Fatal("the caller's client was changed rather than copied")
	}
	from, _ := http.NewRequest(http.MethodGet, "https://a.example/x", nil)
	to, _ := http.NewRequest(http.MethodGet, "http://a.example/x", nil)
	if err := d.client.CheckRedirect(to, []*http.Request{from}); err == nil || called {
		t.Errorf("https to http: %v (the client's own check called: %t)", err, called)
	}
	same, _ := http.NewRequest(http.MethodGet, "https://b.example/x", nil)
	if err := d.client.CheckRedirect(same, []*http.Request{from}); err != nil || !called {
		t.Errorf("https to https: %v (the client's own check called: %t)", err, called)
	}
	if d.Status().Dir != f.dir {
		t.Errorf("Status().Dir %q", d.Status().Dir)
	}
}

// TestPreviousFileNamed: after a newer file replaces an intact one, Status
// and Installed name the previous copy kept beside it.
func TestPreviousFileNamed(t *testing.T) {
	f := newDLFixture(t)
	f.caida.Publish("v4", 1, "rv2-a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 10, 64500)), t0)
	f.caida.Publish("v6", 1, "rv6-a.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
	cfg := f.cfg()
	cfg.Orgs = false
	d := NewDownloader(cfg, Options{Logger: slog.New(f.lc), RandN: maxRand})
	if err := d.Sync(context.Background(), SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	first := d.Status().Files[DatasetV4]
	if first.Previous != nil {
		t.Errorf("a first download has a previous file: %+v", first.Previous)
	}
	f.caida.Publish("v4", 2, "rv2-b.pfx2as.gz", gz(t, asntest.PrefixData("v4", 12, 64501)), t0.Add(24*time.Hour))
	if err := d.Sync(context.Background(), SyncOptions{Force: true}); err != nil {
		t.Fatal(err)
	}
	inst, err := Installed(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	v4 := inst[DatasetV4]
	prev := filepath.Join(f.dir, "pfx2as-v4.prev.gz")
	if v4.Source != "rv2-b.pfx2as.gz" || v4.Previous == nil || v4.Previous.Source != "rv2-a.pfx2as.gz" ||
		v4.Previous.Seq != 1 || v4.Previous.SHA256 != fileSum(t, prev) || v4.Previous.SHA256 != first.SHA256 ||
		!v4.Previous.Generated.Equal(t0) {
		t.Errorf("installed %+v, previous %+v", v4, v4.Previous)
	}
	if !reflect.DeepEqual(d.Status().Files[DatasetV4], v4) {
		t.Errorf("Status %+v, Installed %+v", d.Status().Files[DatasetV4], v4)
	}
	if inst[DatasetV6].Previous != nil {
		t.Error("an unchanged file has a previous one")
	}
}

// TestProductWithoutURL: a program that names itself and gives no page
// sends its name alone, not this package's page.
func TestProductWithoutURL(t *testing.T) {
	f := newDLFixture(t)
	f.caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 4, 64500)), t0)
	f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 4, 64500)), t0)
	f.caida.SetOrg(gz(t, orgTestData), t0)
	d := NewDownloader(f.cfg(), Options{Product: "prog", Logger: slog.New(f.lc), RandN: maxRand})
	if err := d.Sync(context.Background(), SyncOptions{}); err != nil {
		t.Fatal(err)
	}
	reqs := f.caida.Requests()
	if len(reqs) == 0 {
		t.Fatal("no requests")
	}
	for _, r := range reqs {
		// The test binary's version is unknown, so the name is all there is.
		if r.UserAgent != "prog" {
			t.Errorf("User-Agent %q; want %q", r.UserAgent, "prog")
		}
	}
}

// TestSyncReportsBusy: a due Sync that finds another process downloading
// into the directory says so, for each job, and sends nothing.
func TestSyncReportsBusy(t *testing.T) {
	f := newDLFixture(t)
	if err := os.Mkdir(f.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	lock, err := lockASNDir(f.dir) // the other process
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	var installs int
	d := NewDownloader(f.cfg(), Options{Logger: slog.New(f.lc), RandN: maxRand, OnInstall: func() { installs++ }})
	err = d.Sync(context.Background(), SyncOptions{})
	if !errors.Is(err, ErrDirBusy) || errors.Is(err, ErrNotDue) || strings.Count(err.Error(), ErrDirBusy.Error()) != 2 {
		t.Fatalf("Sync: %v; want ErrDirBusy for both jobs", err)
	}
	if n := len(f.caida.Requests()); n != 0 {
		t.Errorf("%d requests while another process held the directory", n)
	}
	// What the other process installs is to be loaded.
	if installs != 2 {
		t.Errorf("OnInstall called %d times; want once a job", installs)
	}
}
