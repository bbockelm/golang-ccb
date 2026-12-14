package ccbserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/asn"
	"github.com/bbockelm/golang-ccb/asn/asntest"
)

// The downloader itself is tested in package asn; these tests are of the
// broker's use of it.

// parseTable builds a table from prefix-to-AS files given as text.
func parseTable(t *testing.T, files ...string) *ASNTable {
	t.Helper()
	names := make([]string, len(files))
	readers := make([]io.Reader, len(files))
	for i, f := range files {
		names[i] = fmt.Sprintf("file%d", i)
		readers[i] = strings.NewReader(f)
	}
	tbl, err := ParseASNTable(names, readers)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

func gz(t testing.TB, s string) []byte { return asntest.Gzip(t, s) }

func writeDataFile(t *testing.T, path string, data []byte, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const orgTestData = `# format: aut|changed|aut_name|org_id|opaque_id|source
64496|20120224|EXAMPLE-AS|EX-ARIN|e5e3_ARIN|ARIN
64497|20120224|OTHER-AS|OT-RIPE|x_RIPE|RIPE
64498|20120224|LOST-AS|NOWHERE|x|ARIN
bogus|20120224|BAD|EX-ARIN|x|ARIN
64499|20120224|EXAMPLE-AS-2|EX-ARIN|e5e3_ARIN|ARIN
# format: org_id|changed|org_name|country|source
EX-ARIN|20120130|Example Networks, Inc.|US|ARIN
OT-RIPE|20120130|Other GmbH|DE|RIPE
`

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// failTransport is a broker with no network.
type failTransport struct{ calls atomic.Int32 }

func (t *failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	t.calls.Add(1)
	return nil, errors.New("dial tcp: network is unreachable")
}

// maxRand returns the largest value: the longest backoff, the latest slot.
func maxRand(n int64) int64 {
	if n <= 0 {
		return 0
	}
	return n - 1
}

func zeroRand(int64) int64 { return 0 }

type dlFixture struct {
	caida *asntest.CAIDA
	base  string
	dir   string
	lc    *logCatcher
}

// newDLFixture serves an asntest.CAIDA over a real HTTP server.
func newDLFixture(t *testing.T) *dlFixture {
	f := &dlFixture{caida: asntest.NewCAIDA(), dir: filepath.Join(t.TempDir(), ASNDownloadDirName), lc: &logCatcher{}}
	ts := httptest.NewServer(f.caida)
	t.Cleanup(ts.Close)
	f.base = ts.URL
	return f
}

func (f *dlFixture) cfg() ASNDownload {
	return ASNDownload{Prefixes: true, Orgs: true, Dir: f.dir,
		URLV4: f.base + "/v4", URLV6: f.base + "/v6", OrgURL: f.base + "/org"}
}

// installFresh downloads every dataset once, so the directory holds intact
// files and a state file that says they are fresh.
func installFresh(t *testing.T, f *dlFixture) {
	t.Helper()
	f.caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 100, 64500)), t0)
	f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
	f.caida.SetOrg(gz(t, orgTestData), t0)
	d := asn.NewDownloader(f.cfg(), asn.Options{Logger: slog.New(f.lc), RandN: maxRand})
	if err := d.Sync(context.Background(), asn.SyncOptions{}); err != nil {
		t.Fatalf("setup download failed: %v; %q", err, f.lc.lines)
	}
	f.caida.Requests()
}

// --- The server ---

func downloadLimits(dir string, classes ...NetworkClass) Limits {
	l := DefaultLimits()
	l.Classes = classes
	l.ASNDownload = ASNDownload{Prefixes: true, Orgs: true, Dir: dir,
		URLV4: "http://caida.test/v4", URLV6: "http://caida.test/v6", OrgURL: "http://caida.test/org"}
	return l
}

var poolClass = NetworkClass{Name: "POOL", ASNs: []uint32{64500}, Limits: DefaultLimits().Default}

func classOf(s *Server, a string) string {
	return s.limits.policy().classify(netip.MustParseAddr(a)).name
}

// TestServerRestartUsesDownloadedFiles: a broker restarted with files on
// disk loads them at once, with no network and before any download, and
// does not schedule a fetch while they are fresh.
func TestServerRestartUsesDownloadedFiles(t *testing.T) {
	f := newDLFixture(t)
	installFresh(t, f)
	l := downloadLimits(f.dir, poolClass)
	srv, lc, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}
	if classOf(srv, "10.0.0.1") != "POOL" || classOf(srv, "2001:db8:1::1") != "POOL" {
		t.Fatal("the downloaded files were not loaded at startup")
	}
	if o, ok := srv.limits.rep.orgs.Load().Lookup(64496); !ok || o.Name != "Example Networks, Inc." {
		t.Error("the organizations file was not loaded at startup")
	}
	if len(lc.linesWith("prefix-to-AS data loaded")) != 1 || len(lc.linesWith("AS organization data loaded")) != 1 {
		t.Errorf("logs %q", lc.lines)
	}
	ad := statsAd(srv)
	if adInt(t, ad, "CCBASNTablePrefixesV4") != 100 || adInt(t, ad, "CCBASNDownloadFailures") != 0 ||
		adInt(t, ad, "CCBASNOrgTableASNs") != 3 || adInt(t, ad, "CCBASNDownloadFileTimeV4") != t0.Unix() {
		t.Errorf("ad %s", ad)
	}
	if s, ok := ad.EvaluateAttrString("CCBASNDownloadFileV4"); !ok || s != "a.pfx2as.gz" {
		t.Errorf("CCBASNDownloadFileV4 = %q", s)
	}
	if next := adInt(t, ad, "CCBASNDownloadNextAttempt"); next < time.Now().Add(time.Hour).Unix() {
		t.Errorf("fresh files, but the next attempt is at %v", time.Unix(next, 0))
	}
	for _, a := range []string{"CCBASNDownloadLastSuccess", "CCBASNDownloadLastAttempt", "CCBASNOrgDownloadLastSuccess",
		"CCBASNOrgDownloadNextAttempt", "CCBASNOrgDownloadFileTime", "CCBASNOrgTableDataTime"} {
		if _, ok := ad.EvaluateAttrInt(a); !ok {
			t.Errorf("ad has no %s", a)
		}
	}
}

// TestServerFallsBackToPreviousDownload: a current file that does not load
// is replaced by the previous download, for both datasets.
func TestServerFallsBackToPreviousDownload(t *testing.T) {
	f := newDLFixture(t)
	installFresh(t, f)
	// The files' names are the download directory's layout, which a
	// restarted broker relies on.
	for cur, prev := range map[string]string{"pfx2as-v4.gz": "pfx2as-v4.prev.gz", "as2org.gz": "as2org.prev.gz"} {
		cur, prev = filepath.Join(f.dir, cur), filepath.Join(f.dir, prev)
		if err := os.Rename(cur, prev); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cur, []byte("<html>oops</html>\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	srv, lc, err := asnServer(t, downloadLimits(f.dir, poolClass))
	if err != nil {
		t.Fatal(err)
	}
	if classOf(srv, "10.0.0.1") != "POOL" {
		t.Error("the previous IPv4 file was not used")
	}
	if srv.limits.rep.orgs.Load() == nil {
		t.Error("the previous organizations file was not used")
	}
	if len(lc.linesWith("prefix-to-AS files did not all load; using the ones that did")) != 1 ||
		len(lc.linesWith("AS organization file did not load; using the previous one")) != 1 {
		t.Errorf("logs %q", lc.lines)
	}
	ad := statsAd(srv)
	if adInt(t, ad, "CCBASNTableLoadFailures") != 1 || adInt(t, ad, "CCBASNOrgTableLoadFailures") != 1 {
		t.Errorf("ad %s", ad)
	}
	// And the downloader sees the damage: it fetches soon.
	if next := adInt(t, ad, "CCBASNDownloadNextAttempt"); next > time.Now().Add(11*time.Minute).Unix() {
		t.Errorf("a damaged current file is not refetched soon: next at %v", time.Unix(next, 0))
	}
}

// TestServerStartsWithoutDownloadedData: no files and no network: the
// broker starts, classes with ASNs match nothing, and it says so.
func TestServerStartsWithoutDownloadedData(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "asn")
	srv, lc, err := asnServer(t, downloadLimits(dir, poolClass))
	if err != nil {
		t.Fatalf("a broker waiting for its first download did not start: %v", err)
	}
	if classOf(srv, "10.0.0.1") != defaultClassName || srv.Limits().ASNTable != nil {
		t.Error("an ASN class matched with no table")
	}
	if len(lc.linesWith("prefix-to-AS data not downloaded yet; network classes that list ASNs match no source")) != 1 {
		t.Errorf("logs %q", lc.lines)
	}
	ad := statsAd(srv)
	if adInt(t, ad, "CCBASNTableLoadFailures") != 0 || adInt(t, ad, "CCBASNDownloadFailures") != 0 {
		t.Errorf("ad %s", ad)
	}
	if _, ok := ad.EvaluateAttrInt("CCBASNTablePrefixesV4"); ok {
		t.Error("prefixes published with no table")
	}
	// Without an ASN class it is not a warning.
	_, lc, err = asnServer(t, downloadLimits(dir))
	if err != nil || len(lc.linesWith("prefix-to-AS data not downloaded yet; running without it")) != 1 {
		t.Errorf("%v %q", err, lc.lines)
	}
	// Explicit files that do not load still refuse a broker that does
	// not download, as before.
	l := downloadLimits(dir, poolClass)
	l.ASNDownload = ASNDownload{}
	l.ASNFiles = []string{filepath.Join(dir, "missing")}
	if _, _, err := asnServer(t, l); err == nil {
		t.Error("a broker with missing files and no download started")
	}
}

// TestServerReloadsAfterDownload: a download puts the new table in force
// without a reconfig, keeping the rate buckets; the organizations file goes
// into the lockout log lines and not the journal records.
func TestServerReloadsAfterDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The bubble's clock starts in 2000; the data is a day old by it.
		t0 := time.Now().Add(-24 * time.Hour)
		caida := asntest.NewCAIDA()
		caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 10, 64500)), t0)
		caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
		caida.SetOrg(gz(t, "# format: aut|org_id\n64500|EX\n# format: org_id|org_name|country\nEX|Example Org|US\n"), t0)
		dir := filepath.Join(t.TempDir(), "asn")
		l := downloadLimits(dir, poolClass)
		l.BanMode = BanEnforce
		lc := &logCatcher{}
		j := &fakeJournal{}
		srv, err := New(Config{PublicAddress: "127.0.0.1:9618", Security: plaintextSec(), Limits: l,
			Logger: slog.New(lc), LockoutJournal: j,
			asnHooks: &asnDownloadHooks{client: &http.Client{Transport: asntest.HandlerTransport{Handler: caida}}, randN: zeroRand}})
		if err != nil {
			t.Fatal(err)
		}
		if classOf(srv, "10.0.0.1") != defaultClassName {
			t.Fatal("classified before any download")
		}
		// A bucket that a policy swap would empty.
		if err := srv.limits.take(context.Background(), kindRegister, 0, ep("192.0.2.7")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		srv.startASNDownload(ctx)
		time.Sleep(time.Minute + time.Second) // zeroRand: the first attempt a minute after the start
		synctest.Wait()
		if classOf(srv, "10.0.0.1") != "POOL" {
			t.Fatal("the downloaded table was not put in force")
		}
		srv.limits.mu.Lock()
		kept := len(srv.limits.buckets)
		srv.limits.mu.Unlock()
		if kept == 0 {
			t.Error("the reload emptied the rate buckets")
		}
		if o := srv.limits.rep.orgs.Load(); o == nil {
			t.Fatal("the organizations file was not loaded")
		}
		// The broker's downloads name htc-ccb, and nothing about the site.
		reqs := caida.Requests()
		if len(reqs) == 0 {
			t.Fatal("no requests")
		}
		for _, r := range reqs {
			if !strings.HasPrefix(r.UserAgent, "htc-ccb") || !strings.HasSuffix(r.UserAgent, " (+https://github.com/bbockelm/golang-ccb)") {
				t.Errorf("User-Agent %q", r.UserAgent)
			}
		}

		feed(srv.limits, authFail("10.0.0.9"), 30)
		synctest.Wait()
		if w := lc.linesWith("source locked out"); len(w) != 1 || !strings.Contains(w[0], "asn_org=AS64500 Example Org (US)") {
			t.Errorf("lockout log %q", w)
		}
		for _, e := range j.of(recordLockoutStart) {
			for k, v := range e.Details {
				if strings.Contains(strings.ToLower(k), "org") || strings.Contains(fmt.Sprint(v), "Example Org") {
					t.Errorf("journal record carries the organization: %s=%v", k, v)
				}
			}
		}
		cancel()
		synctest.Wait()
	})
}

// TestReconfigRestartsDownloads: SetLimits with other download settings
// stops the old downloader (waiting for it) and starts a new one; turning
// downloads off drops the organizations table and the downloader.
func TestReconfigRestartsDownloads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		net := &failTransport{}
		dir := filepath.Join(t.TempDir(), "asn")
		l := downloadLimits(dir)
		srv, err := New(Config{PublicAddress: "127.0.0.1:9618", Security: plaintextSec(), Limits: l,
			Logger: slog.New(&logCatcher{}), asnHooks: &asnDownloadHooks{client: &http.Client{Transport: net}, randN: zeroRand}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		srv.startASNDownload(ctx)
		first := srv.asnDL.Load()
		if err := srv.SetLimits(l); err != nil || srv.asnDL.Load() != first {
			t.Fatal("an unchanged reconfig restarted the downloader")
		}
		l2 := l
		l2.ASNDownload.Interval = 2 * time.Hour
		if err := srv.SetLimits(l2); err != nil || srv.asnDL.Load() == first || srv.asnDL.Load() == nil {
			t.Fatal("a changed reconfig did not restart the downloader")
		}
		l3 := l
		l3.ASNDownload = ASNDownload{}
		if err := srv.SetLimits(l3); err != nil || srv.asnDL.Load() != nil || srv.limits.rep.orgs.Load() != nil {
			t.Fatal("turning downloads off left them running")
		}
		if _, ok := statsAd(srv).EvaluateAttrInt("CCBASNDownloadFailures"); ok {
			t.Error("download attributes published with downloads off")
		}
		time.Sleep(48 * time.Hour)
		synctest.Wait()
		if n := net.calls.Load(); n != 0 {
			t.Errorf("%d requests after downloads were turned off", n)
		}
		cancel()
		synctest.Wait()
	})
}

func TestLimitsFromConfigASNDownload(t *testing.T) {
	spool := map[string]string{"SPOOL": "/var/lib/condor/spool"}
	with := func(kv ...string) map[string]string {
		m := map[string]string{}
		for k, v := range spool {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	dir := filepath.Join("/var/lib/condor/spool", ASNDownloadDirName)
	for _, c := range []struct {
		name string
		cfg  map[string]string
		want ASNDownload
	}{
		{"default: both, under SPOOL", with(), ASNDownload{Prefixes: true, Orgs: true, Dir: dir}},
		{"no SPOOL: off", map[string]string{}, ASNDownload{}},
		{"files of one's own: off", with("CCB_LIMIT_ASN_FILES", "/x"), ASNDownload{}},
		{"files and download", with("CCB_LIMIT_ASN_FILES", "/x", "CCB_LIMIT_ASN_DOWNLOAD", "true"),
			ASNDownload{Prefixes: true, Orgs: true, Dir: dir}},
		{"files and organizations", with("CCB_LIMIT_ASN_FILES", "/x", "CCB_LIMIT_ASN_ORG_DOWNLOAD", "yes"),
			ASNDownload{Orgs: true, Dir: dir}},
		{"no organizations", with("CCB_LIMIT_ASN_ORG_DOWNLOAD", "false"), ASNDownload{Prefixes: true, Dir: dir}},
		{"off", with("CCB_LIMIT_ASN_DOWNLOAD", "false"), ASNDownload{}},
		{"everything set", map[string]string{
			"CCB_LIMIT_ASN_DOWNLOAD_DIR":          "/srv/asn",
			"CCB_LIMIT_ASN_DOWNLOAD_URL_V4":       "https://mirror.example/v4",
			"CCB_LIMIT_ASN_DOWNLOAD_URL_V6":       "http://mirror.example/v6/",
			"CCB_LIMIT_ASN_ORG_DOWNLOAD_URL":      "https://mirror.example/org",
			"CCB_LIMIT_ASN_DOWNLOAD_INTERVAL":     "43200",
			"CCB_LIMIT_ASN_ORG_DOWNLOAD_INTERVAL": "86400",
		}, ASNDownload{Prefixes: true, Orgs: true, Dir: "/srv/asn", URLV4: "https://mirror.example/v4",
			URLV6: "http://mirror.example/v6/", OrgURL: "https://mirror.example/org",
			Interval: 12 * time.Hour, OrgInterval: 24 * time.Hour}},
	} {
		got, err := LimitsFromConfig(mapConfig(c.cfg))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got.ASNDownload != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got.ASNDownload, c.want)
		}
	}
	// A class with ASNs needs no files when they are downloaded.
	got, err := LimitsFromConfig(mapConfig(with("CCB_LIMIT_CLASSES", "POOL", "CCB_LIMIT_POOL_ASNS", "64500")))
	if err != nil || !got.ASNDownload.Prefixes {
		t.Errorf("an ASN class with downloads: %v", err)
	}
	if !strings.Contains(strings.Join(got.Describe(), "\n"), "asn download: prefix-to-AS every 24h0m0s from "+DefaultASNPrefixURLV4) {
		t.Errorf("Describe: %q", got.Describe())
	}
	for name, cfg := range map[string]map[string]string{
		"interval under an hour": with("CCB_LIMIT_ASN_DOWNLOAD_INTERVAL", "600"),
		"org interval zero":      with("CCB_LIMIT_ASN_ORG_DOWNLOAD_INTERVAL", "0"),
		"ftp URL":                with("CCB_LIMIT_ASN_DOWNLOAD_URL_V4", "ftp://x.example/"),
		"URL with credentials":   with("CCB_LIMIT_ASN_ORG_DOWNLOAD_URL", "https://u:p@x.example/"),
		"not a bool":             with("CCB_LIMIT_ASN_DOWNLOAD", "sometimes"),
		"on with nowhere to go":  {"CCB_LIMIT_ASN_DOWNLOAD": "true"},
		"orgs with nowhere":      {"CCB_LIMIT_ASN_ORG_DOWNLOAD": "true", "CCB_LIMIT_ASN_DOWNLOAD": "false"},
		"ASN class, no data":     {"CCB_LIMIT_CLASSES": "POOL", "CCB_LIMIT_POOL_ASNS": "64500"},
	} {
		if _, err := LimitsFromConfig(mapConfig(cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestASNDownloadKnobsAreDocumented: every download knob is in the
// rate-limit reference.
func TestASNDownloadKnobsAreDocumented(t *testing.T) {
	doc := string(readFile(t, filepath.Join("docs", "RATE_LIMITS.md")))
	for _, k := range []string{knobASNDownload, knobASNDownloadDir, knobASNDownloadURLV4, knobASNDownloadURLV6,
		knobASNDownloadInterval, knobASNOrgDownload, knobASNOrgDownloadURL, knobASNOrgDownloadInterval} {
		if !strings.Contains(doc, "`"+k+"`") {
			t.Errorf("%s is not in docs/RATE_LIMITS.md", k)
		}
	}
	mon := string(readFile(t, filepath.Join("docs", "MONITORING.md")))
	for _, a := range []string{"CCBASNDownloadLastAttempt", "CCBASNDownloadLastSuccess", "CCBASNDownloadFailures",
		"CCBASNDownloadNextAttempt", "CCBASNDownloadFileV4", "CCBASNDownloadFileTimeV4", "CCBASNOrgDownloadFile",
		"CCBASNOrgTableASNs", "CCBASNOrgTableLoadFailures"} {
		if !strings.Contains(mon, a) {
			t.Errorf("%s is not in docs/MONITORING.md", a)
		}
	}
}
