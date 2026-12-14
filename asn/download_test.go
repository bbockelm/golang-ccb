package asn

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bbockelm/golang-ccb/asn/asntest"
)

// failTransport is a process with no network.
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
	t       *testing.T
	caida   *asntest.CAIDA
	base    string
	dir     string
	updates atomic.Int32
	lc      *logCatcher
	hooks   *asnDownloadHooks
}

// newDLFixture serves a fakeCAIDA over a real HTTP server.
func newDLFixture(t *testing.T) *dlFixture {
	f := &dlFixture{t: t, caida: asntest.NewCAIDA(), dir: filepath.Join(t.TempDir(), "asn"), lc: &logCatcher{}}
	ts := httptest.NewServer(f.caida)
	t.Cleanup(ts.Close)
	f.base = ts.URL
	f.hooks = &asnDownloadHooks{randN: maxRand}
	return f
}

func (f *dlFixture) cfg() Config {
	return Config{Prefixes: true, Orgs: true, Dir: f.dir,
		URLV4: f.base + "/v4", URLV6: f.base + "/v6", OrgURL: f.base + "/org"}
}

func (f *dlFixture) downloader() *Downloader {
	return newASNDownloader(f.cfg(), slog.New(f.lc), f.hooks, func() { f.updates.Add(1) })
}

// asnDownloadHooks are the Options the tests vary.
type asnDownloadHooks struct {
	client *http.Client
	randN  func(n int64) int64
}

func newASNDownloader(cfg Config, log *slog.Logger, hooks *asnDownloadHooks, updated func()) *Downloader {
	opts := Options{Logger: log, OnInstall: updated}
	if hooks != nil {
		opts.Client, opts.RandN = hooks.client, hooks.randN
	}
	return NewDownloader(cfg, opts)
}

func (d *Downloader) job(name string) *asnJob {
	for _, j := range d.jobs {
		if j.name == name {
			return j
		}
	}
	return nil
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func TestNewestLogEntry(t *testing.T) {
	now := time.Unix(1797200000, 0)
	e, err := newestLogEntry([]byte("# Format: 1\n# 9999 1 x\n"+
		"6828\t1797095889\t2026/12/routeviews-rv2-20261211-1200.pfx2as.gz\n"+
		"6829\t1797182273\t2026/12/routeviews-rv2-20261212-1200.pfx2as.gz\n"+
		"6827\t1797009461\t2026/12/routeviews-rv2-20261210-1200.pfx2as.gz\n"+
		"9000\t1\t../../etc/passwd\n"+
		"9001\t1\t/etc/passwd\n"+
		"9002\t1\t2026/../x.gz\n"+
		"9003\t1\thttps://elsewhere.example/x.gz\n"+
		"9004\t1\t2026//x.gz\n"+
		"9005\tnot-a-time\t2026/12/x.gz\n"+
		"short line\n"), now)
	if err != nil || e.seq != 6829 || e.time != 1797182273 || e.path != "2026/12/routeviews-rv2-20261212-1200.pfx2as.gz" {
		t.Errorf("newest = %+v, %v", e, err)
	}
	for _, body := range []string{"", "# Format: 1\n", "<html>Not Found</html>\n"} {
		if _, err := newestLogEntry([]byte(body), now); err == nil {
			t.Errorf("%q: no error", body)
		}
	}
	// Newest by time: a back-filled old file with a higher sequence number
	// does not win, nor does an entry dated far in the future; a tie in
	// time goes to the higher sequence number.
	e, err = newestLogEntry([]byte(
		"10\t1797100000\t2026/12/new.gz\n"+
			"11\t1700000000\t2023/11/backfill.gz\n"+
			"12\t9999999999\t2286/11/typo.gz\n"+
			"13\t1797300000\t2026/12/tomorrow.gz\n"+
			"14\t1700000001\t2023/11/backfill-later.gz\n"), now)
	if err != nil || e.path != "2026/12/tomorrow.gz" {
		t.Errorf("newest = %+v, %v; want the entry a day ahead, within the skew", e, err)
	}
	e, _ = newestLogEntry([]byte("10\t1797100000\t2026/12/a.gz\n11\t1797100000\t2026/12/b.gz\n"), now)
	if e.path != "2026/12/b.gz" {
		t.Errorf("a tie in time went to %q", e.path)
	}
	if _, err := newestLogEntry([]byte("12\t9999999999\t2286/11/typo.gz\n"), now); err == nil {
		t.Error("an entry dated centuries ahead was taken")
	}
}

// TestASNDownloadFetchesNewest: the downloader finds the newest file in
// each creation log and installs it; with nothing new it asks for the logs
// conditionally and fetches nothing else; a newer file is installed with the
// old one kept as the previous file and the server's time on it.
func TestASNDownloadFetchesNewest(t *testing.T) {
	f := newDLFixture(t)
	v4a := gz(t, asntest.PrefixData("v4", 100, 64500))
	v6a := gz(t, asntest.PrefixData("v6", 50, 64500))
	p4 := f.caida.Publish("v4", 1, "routeviews-rv2-20261210-1200.pfx2as.gz", v4a, t0)
	f.caida.Publish("v6", 1, "routeviews-rv6-20261210-1200.pfx2as.gz", v6a, t0)
	d := f.downloader()
	j := d.job(JobPrefixes)
	ctx := context.Background()

	d.attempt(ctx, j)
	checkFirstRequests(t, f.caida.Requests(), []string{"/v4/" + asnCreationLog, "/v4/" + p4, "/v6/" + asnCreationLog,
		"/v6/2026/12/routeviews-rv6-20261210-1200.pfx2as.gz"})
	if !bytes.Equal(readFile(t, d.store.current(asnSetV4)), v4a) || !bytes.Equal(readFile(t, d.store.current(asnSetV6)), v6a) {
		t.Fatal("the files were not installed")
	}
	if fileExists(d.store.prev(asnSetV4)) {
		t.Error("a previous file appeared from nowhere")
	}
	if f.updates.Load() != 1 || j.fails != 0 {
		t.Errorf("updates %d, failures %d", f.updates.Load(), j.fails)
	}
	st := dlStatus(d, JobPrefixes)
	if st.LastSuccess.IsZero() || st.LastAttempt.IsZero() {
		t.Errorf("status %+v", st)
	}

	// Nothing new: the logs are asked for conditionally, and that is all.
	d.attempt(ctx, j)
	checkConditionalOnly(t, f.caida.Requests())
	if f.updates.Load() != 1 {
		t.Error("an unchanged dataset triggered a reload")
	}

	// A newer IPv4 file.
	t1 := t0.Add(24 * time.Hour)
	v4b := gz(t, asntest.PrefixData("v4", 120, 64501))
	p4b := f.caida.Publish("v4", 2, "routeviews-rv2-20261211-1200.pfx2as.gz", v4b, t1)
	d.attempt(ctx, j)
	reqs := f.caida.Requests()
	if len(reqs) != 3 || reqs[1].Path != "/v4/"+p4b {
		t.Fatalf("requests %+v", reqs)
	}
	if !bytes.Equal(readFile(t, d.store.current(asnSetV4)), v4b) || !bytes.Equal(readFile(t, d.store.prev(asnSetV4)), v4a) {
		t.Fatal("the new file was not installed with the old one kept")
	}
	if fi, err := os.Stat(d.store.current(asnSetV4)); err != nil || !fi.ModTime().Equal(t1) {
		t.Errorf("installed file's time %v, want the server's %v", fi.ModTime(), t1)
	}
	if f.updates.Load() != 2 {
		t.Errorf("updates %d", f.updates.Load())
	}
	if m, _ := filepath.Glob(filepath.Join(f.dir, asnTempPattern)); len(m) != 0 {
		t.Errorf("temporary files left: %q", m)
	}

	// The state survives a restart: a new downloader knows what it has.
	d2 := f.downloader()
	if fs := d2.st.Files["v4"]; fs == nil || fs.Source != p4b || fs.Records != 120 || fs.LogETag == "" {
		t.Errorf("state after restart %+v", fs)
	}
	if st := dlStatus(d2, JobPrefixes); st.LastSuccess.IsZero() {
		t.Error("last success lost on restart")
	}
}

func dlStatus(d *Downloader, job string) JobStatus { return d.Status().Jobs[job] }

// checkFirstRequests: a first check fetches want, unconditionally, naming
// the software and not the host.
func checkFirstRequests(t *testing.T, reqs []asntest.Request, want []string) {
	t.Helper()
	var paths []string
	host, _ := os.Hostname()
	for _, r := range reqs {
		paths = append(paths, r.Path)
		if r.IfNoneMatch != "" || r.IfModifiedSince != "" {
			t.Errorf("first fetch of %s was conditional", r.Path)
		}
		if r.UserAgent != userAgent(defaultProduct, defaultProductURL, defaultProductModule) || !strings.HasPrefix(r.UserAgent, defaultProduct) || !strings.Contains(r.UserAgent, defaultProductURL) {
			t.Errorf("User-Agent %q", r.UserAgent)
		}
		if host != "" && strings.Contains(r.UserAgent, host) {
			t.Errorf("User-Agent %q names the host", r.UserAgent)
		}
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("requests %q, want %q", paths, want)
	}
}

// checkConditionalOnly: a check with nothing new asks for each creation log
// conditionally, is answered 304, and asks for nothing else.
func checkConditionalOnly(t *testing.T, reqs []asntest.Request) {
	t.Helper()
	if len(reqs) != 2 {
		t.Fatalf("requests with nothing new: %+v", reqs)
	}
	for _, r := range reqs {
		if !strings.HasSuffix(r.Path, asnCreationLog) || r.IfNoneMatch == "" || r.IfModifiedSince == "" ||
			r.Status != http.StatusNotModified {
			t.Errorf("request %+v: want a conditional request for the log, answered 304", r)
		}
	}
}

// TestASNDownloadRefusesBadFiles: a file that does not decompress in full,
// does not parse, has no prefixes of its family, or has fewer than half the
// prefixes of the one it would replace is not installed; the failure waits
// for the next scheduled check rather than backing off, and the refused file
// is not downloaded again.
func TestASNDownloadRefusesBadFiles(t *testing.T) {
	good := gz(t, asntest.PrefixData("v4", 100, 64500))
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"not a pfx2as file", []byte("<html><body>Service unavailable</body></html>\n")},
		{"wrong family", gz(t, asntest.PrefixData("v6", 100, 64500))},
		{"collapse", gz(t, asntest.PrefixData("v4", 49, 64500))},
		{"gzip inside gzip", gz(t, string(gz(t, asntest.PrefixData("v4", 100, 64500))))},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newDLFixture(t)
			f.caida.Publish("v4", 1, "a.pfx2as.gz", good, t0)
			f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
			d := f.downloader()
			j := d.job(JobPrefixes)
			ctx := context.Background()
			d.attempt(ctx, j)
			f.caida.Requests()
			rel := f.caida.Publish("v4", 2, "b.pfx2as.gz", c.data, t0.Add(24*time.Hour))

			before := time.Now()
			d.attempt(ctx, j)
			if !bytes.Equal(readFile(t, d.store.current(asnSetV4)), good) || fileExists(d.store.prev(asnSetV4)) {
				t.Fatal("a refused file was installed")
			}
			if f.updates.Load() != 1 {
				t.Error("a refused file triggered a reload")
			}
			if j.fails != 1 || j.next.Before(before.Add(j.interval/2)) {
				t.Errorf("failures %d, next %v: want the next scheduled check, not a retry", j.fails, j.next.Sub(before))
			}
			if d.st.Files["v4"].Rejected != rel {
				t.Errorf("rejected %q", d.st.Files["v4"].Rejected)
			}
			if len(f.lc.linesWith("prefix-to-AS data file refused")) != 1 {
				t.Errorf("refusal not logged: %q", f.lc.lines)
			}
			f.caida.Requests()

			d.attempt(ctx, j)
			for _, r := range f.caida.Requests() {
				if strings.HasSuffix(r.Path, rel) {
					t.Error("a refused file was downloaded again")
				}
			}
			// Waiting on a refused file is not a success: the data is
			// not current.
			if j.fails != 2 || !d.jobState(j).LastSuccess.Before(before) {
				t.Errorf("failures %d while the newest file is one refused; want 2, and no success", j.fails)
			}
		})
	}

	// A first download has nothing to compare with: a file of the wrong
	// family is still refused.
	t.Run("wrong family, first download", func(t *testing.T) {
		f := newDLFixture(t)
		f.caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v6", 100, 64500)), t0)
		f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
		d := f.downloader()
		d.attempt(context.Background(), d.job(JobPrefixes))
		if fileExists(d.store.current(asnSetV4)) || !fileExists(d.store.current(asnSetV6)) {
			t.Error("an IPv6 file was installed as the IPv4 one, or the IPv6 one was not installed")
		}
	})

	// Just over half is accepted.
	f := newDLFixture(t)
	f.caida.Publish("v4", 1, "a.pfx2as.gz", good, t0)
	f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
	d := f.downloader()
	d.attempt(context.Background(), d.job(JobPrefixes))
	half := gz(t, asntest.PrefixData("v4", 50, 64500))
	f.caida.Publish("v4", 2, "b.pfx2as.gz", half, t0.Add(time.Hour))
	d.attempt(context.Background(), d.job(JobPrefixes))
	if !bytes.Equal(readFile(t, d.store.current(asnSetV4)), half) {
		t.Error("a file with half the prefixes was refused")
	}
}

// TestASNDownloadRetryPolicy: 408, 429 and 5xx back off, honouring
// Retry-After; other 4xx wait for the next scheduled check; a body cut short
// is retried; consecutive failures double the backoff up to its cap, and a
// success resets it.
func TestASNDownloadRetryPolicy(t *testing.T) {
	for _, c := range []struct {
		name      string
		status    int
		header    string
		retry     bool
		minWait   time.Duration
		shortBody bool
	}{
		{"503 with Retry-After", http.StatusServiceUnavailable, "7200", true, 2 * time.Hour, false},
		{"429", http.StatusTooManyRequests, "", true, asnRetryBase - time.Second, false},
		{"408", http.StatusRequestTimeout, "", true, asnRetryBase - time.Second, false},
		{"500", http.StatusInternalServerError, "", true, asnRetryBase - time.Second, false},
		{"404", http.StatusNotFound, "", false, 12 * time.Hour, false},
		{"403", http.StatusForbidden, "", false, 12 * time.Hour, false},
		{"404 with Retry-After past the slot, capped at the interval", http.StatusNotFound, "172800", false, 24 * time.Hour, false},
		{"503 with a week's Retry-After, capped", http.StatusServiceUnavailable, "604800", true, 24 * time.Hour, false},
		{"short body", 0, "", true, asnRetryBase - time.Second, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newDLFixture(t)
			f.caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 10, 64500)), t0)
			f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
			f.caida.SetOverride(func(w http.ResponseWriter, r *http.Request) bool {
				if c.shortBody {
					if strings.HasSuffix(r.URL.Path, ".pfx2as.gz") {
						w.Header().Set("Content-Length", "100000")
						_, _ = w.Write([]byte{0x1f, 0x8b})
						return true
					}
					return false
				}
				if c.header != "" {
					w.Header().Set("Retry-After", c.header)
				}
				w.WriteHeader(c.status)
				return true
			})
			d := f.downloader()
			j := d.job(JobPrefixes)
			before := time.Now()
			d.attempt(context.Background(), j)
			wait := j.next.Sub(before)
			if j.fails != 1 || wait < c.minWait {
				t.Errorf("failures %d, next in %v; want at least %v", j.fails, wait, c.minWait)
			}
			if c.retry && c.header == "" && wait > asnRetryBase+time.Minute {
				t.Errorf("next in %v; want a first backoff of at most %v", wait, asnRetryBase)
			}
			if wait > 37*time.Hour {
				t.Errorf("next in %v: a Retry-After honoured past one interval", wait)
			}
			if reqs := f.caida.Requests(); c.retry && len(reqs) != map[bool]int{true: 2, false: 1}[c.shortBody] {
				t.Errorf("a retryable failure went on to other requests: %+v", reqs)
			}
			if !c.retry && len(f.caida.Requests()) != 0 {
				t.Error("unexpected requests")
			}
			if fileExists(d.store.current(asnSetV4)) {
				t.Error("a file was installed")
			}
			if len(f.lc.linesWith(prefixFailWarn)) != 1 {
				t.Errorf("failure not logged once: %q", f.lc.lines)
			}
		})
	}

	// Doubling, the cap, and the reset.
	f := newDLFixture(t)
	f.caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 10, 64500)), t0)
	f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
	f.caida.SetOverride(func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	})
	d := f.downloader()
	j := d.job(JobPrefixes)
	for n := 1; n <= 12; n++ {
		before := time.Now()
		d.attempt(context.Background(), j)
		want := min(asnRetryBase<<(n-1), asnRetryCap)
		if got := j.next.Sub(before); j.fails != n || got < want-time.Second || got > want+time.Second {
			t.Errorf("failure %d: next in %v, want %v", n, got, want)
		}
	}
	if w := f.lc.linesWith(prefixFailWarn); len(w) != 1 {
		t.Errorf("%d warnings for 12 failures in a burst; want 1, the rest at debug", len(w))
	}
	// A restart remembers the run of failures, and waits a backoff after
	// the last attempt.
	f.hooks.randN = maxRand
	d2 := f.downloader()
	if j2 := d2.job(JobPrefixes); j2.fails != 12 || time.Until(j2.next) < asnRetryCap-time.Minute {
		t.Errorf("after a restart: %d failures, next in %v; want 12 and the capped backoff", j2.fails, time.Until(j2.next))
	}
	f.caida.SetOverride(nil)
	d.attempt(context.Background(), j)
	if j.fails != 0 || d.jobState(j).Failures != 0 || len(f.lc.linesWith("prefix-to-AS data download succeeded after failures")) != 1 {
		t.Errorf("a success did not reset the backoff: %d failures", j.fails)
	}
}

func TestASNBackoffAndSlot(t *testing.T) {
	d := &Downloader{randN: zeroRand}
	if got := d.backoff(1); got != asnRetryMin {
		t.Errorf("backoff with no jitter = %v, want the floor %v", got, asnRetryMin)
	}
	d.randN = maxRand
	for n, want := range map[int]time.Duration{0: asnRetryBase, 1: asnRetryBase, 2: 2 * asnRetryBase,
		3: 4 * asnRetryBase, 8: 128 * asnRetryBase, 9: asnRetryCap, 64: asnRetryCap} {
		if got := d.backoff(n); got < want-time.Nanosecond || got > want {
			t.Errorf("backoff(%d) = %v, want just under %v", n, got, want)
		}
	}
	// Full jitter: the whole range is used.
	var draws []int64
	d.randN = func(n int64) int64 { draws = append(draws, n); return n / 2 }
	if got := d.backoff(3); got != 2*asnRetryBase {
		t.Errorf("backoff(3) at mid-range = %v", got)
	}
	if !slices.Equal(draws, []int64{int64(4 * asnRetryBase)}) {
		t.Errorf("draws %v", draws)
	}

	// Slots: this broker's phase of the interval, at or after t, with up
	// to an hour of jitter.
	j := &asnJob{interval: 24 * time.Hour, phase: 5 * time.Hour}
	d.randN = zeroRand
	at := time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC)
	if got := d.slot(j, at); !got.Equal(time.Date(2026, 12, 10, 5, 0, 0, 0, time.UTC)) {
		t.Errorf("slot = %v", got)
	}
	if got := d.slot(j, at.Add(3*time.Hour)); !got.Equal(time.Date(2026, 12, 11, 5, 0, 0, 0, time.UTC)) {
		t.Errorf("slot after the phase = %v", got)
	}
	d.randN = maxRand
	if got := d.slot(j, at); got.Sub(time.Date(2026, 12, 10, 5, 0, 0, 0, time.UTC)) != time.Hour-1 {
		t.Errorf("slot jitter = %v", got)
	}
	// Weekly: the jitter is still an hour at most.
	j = &asnJob{interval: 7 * 24 * time.Hour, phase: 0}
	if got := d.slot(j, at); got.Sub(at) > 7*24*time.Hour+time.Hour {
		t.Errorf("weekly slot %v away", got.Sub(at))
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":                              0,
		"120":                           2 * time.Minute,
		"0":                             0,
		"-5":                            0,
		"junk":                          0,
		"99999999999":                   asnMaxRetryAfter,
		"Thu, 10 Dec 2026 13:00:00 GMT": time.Hour,
		"Thu, 10 Dec 2026 11:00:00 GMT": 0,
		"Mon, 10 Dec 2029 11:00:00 GMT": asnMaxRetryAfter,
	} {
		if got := parseRetryAfter(v, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestASNRedirectPolicy(t *testing.T) {
	mk := func(u string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, u, nil)
		return r
	}
	if err := checkASNRedirect(mk("http://mirror.example/x"), []*http.Request{mk("https://publicdata.caida.org/x")}); err == nil {
		t.Error("a redirect from https to http was followed")
	}
	if err := checkASNRedirect(mk("https://mirror.example/x"), []*http.Request{mk("https://publicdata.caida.org/x")}); err != nil {
		t.Error(err)
	}
	if err := checkASNRedirect(mk("http://b.example/x"), []*http.Request{mk("http://a.example/x")}); err != nil {
		t.Error(err)
	}
	via := make([]*http.Request, asnMaxRedirects)
	for i := range via {
		via[i] = mk("https://a.example/x")
	}
	if err := checkASNRedirect(mk("https://a.example/y"), via); err == nil {
		t.Error("redirects followed without end")
	}
}

// installFresh downloads every dataset once, so the directory holds intact
// files and a state file that says they are fresh.
func installFresh(t *testing.T, f *dlFixture) {
	t.Helper()
	f.caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 100, 64500)), t0)
	f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
	f.caida.SetOrg(gz(t, orgTestData), t0)
	d := f.downloader()
	for _, j := range d.jobs {
		d.attempt(context.Background(), j)
		if j.fails != 0 {
			t.Fatalf("%s: setup download failed: %q", j.name, f.lc.lines)
		}
	}
	f.caida.Requests()
}

// TestASNFirstAttempt: with intact files checked within the interval, a
// starting broker does not fetch until its next scheduled check, at least
// half an interval after the last one; otherwise it fetches a few minutes
// after starting, but no sooner than a backoff after a failed attempt.
func TestASNFirstAttempt(t *testing.T) {
	f := newDLFixture(t)
	installFresh(t, f)

	f.hooks.randN = zeroRand
	d := f.downloader()
	now := time.Now()
	for _, j := range d.jobs {
		last := d.jobState(j).LastSuccess
		if j.next.Before(last.Add(j.interval/2)) || j.next.Before(now.Add(time.Hour)) {
			t.Errorf("%s: fresh files, but the first attempt is in %v", j.name, j.next.Sub(now))
		}
	}

	// A current file that is not the one recorded is not fresh.
	if err := os.WriteFile(d.store.current(asnSetV6), []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	d = f.downloader()
	now = time.Now()
	if j := d.job(JobPrefixes); j.next.Sub(now) > asnStartupMin+time.Second {
		t.Errorf("damaged files, but the first attempt is in %v", j.next.Sub(now))
	}
	if j := d.job(JobOrgs); j.next.Sub(now) < time.Hour {
		t.Errorf("the organizations file is intact, but is fetched in %v", j.next.Sub(now))
	}

	// Stale: checked more than an interval ago.
	st, err := d.store.readState()
	if err != nil {
		t.Fatal(err)
	}
	st.Jobs[JobOrgs].LastSuccess = time.Now().Add(-8 * 24 * time.Hour)
	// A run of failures: no sooner than a backoff after the last attempt.
	st.Jobs[JobPrefixes].Failures = 6
	st.Jobs[JobPrefixes].LastAttempt = time.Now().Add(-time.Minute)
	if err := d.store.writeState(st); err != nil {
		t.Fatal(err)
	}
	f.hooks.randN = maxRand
	d = f.downloader()
	now = time.Now()
	if j := d.job(JobOrgs); j.next.Sub(now) > asnStartupMin+asnStartupSpread {
		t.Errorf("stale organizations file fetched in %v", j.next.Sub(now))
	}
	if j := d.job(JobPrefixes); j.next.Sub(now) < 150*time.Minute || j.fails != 6 {
		t.Errorf("after 6 failures, the first attempt is in %v (failures %d); want about 160m", j.next.Sub(now), j.fails)
	}

	// No state at all.
	f2 := newDLFixture(t)
	d = f2.downloader()
	now = time.Now()
	for _, j := range d.jobs {
		if w := j.next.Sub(now); w < asnStartupMin-time.Second || w > asnStartupMin+asnStartupSpread {
			t.Errorf("%s: nothing on disk, first attempt in %v", j.name, w)
		}
	}
}

// TestASNOrgDownload: the organizations file is fetched conditionally on
// the copy installed; a changed one is installed with the old kept; a bad
// one is refused and, by its ETag, not downloaded again.
func TestASNOrgDownload(t *testing.T) {
	f := newDLFixture(t)
	a := gz(t, orgFile(64500, 100))
	f.caida.SetOrg(a, t0)
	d := f.downloader()
	j := d.job(JobOrgs)
	ctx := context.Background()
	d.attempt(ctx, j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetOrg)), a) || f.updates.Load() != 1 {
		t.Fatal("not installed")
	}
	reqs := f.caida.Requests()
	if len(reqs) != 1 || reqs[0].IfNoneMatch != "" {
		t.Fatalf("requests %+v", reqs)
	}

	d.attempt(ctx, j)
	reqs = f.caida.Requests()
	if len(reqs) != 1 || reqs[0].IfNoneMatch == "" || reqs[0].IfModifiedSince == "" || reqs[0].Status != http.StatusNotModified {
		t.Fatalf("second check %+v: want conditional and 304", reqs)
	}

	b := gz(t, orgFile(64500, 120))
	f.caida.SetOrg(b, t0.Add(30*24*time.Hour))
	d.attempt(ctx, j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetOrg)), b) || !bytes.Equal(readFile(t, d.store.prev(asnSetOrg)), a) {
		t.Fatal("new file not installed with the old kept")
	}

	bad := gz(t, orgFile(64500, 10)) // a collapse
	f.caida.SetOrg(bad, t0.Add(60*24*time.Hour))
	f.caida.Requests()
	d.attempt(ctx, j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetOrg)), b) || j.fails != 1 {
		t.Fatal("a collapsed file was installed")
	}
	f.caida.Requests()
	d.attempt(ctx, j)
	reqs = f.caida.Requests()
	if len(reqs) != 1 || reqs[0].Status != http.StatusNotModified || reqs[0].IfNoneMatch != d.st.Files["org"].RejectedETag ||
		reqs[0].IfModifiedSince != "" {
		t.Errorf("after a refusal %+v: want If-None-Match naming the refused copy alone, answered 304", reqs)
	}
	if j.fails != 2 {
		t.Errorf("failures %d while the server still has the refused file; want 2", j.fails)
	}
	// A newer file ends the wait.
	c := gz(t, orgFile(64500, 130))
	f.caida.SetOrg(c, t0.Add(90*24*time.Hour))
	d.attempt(ctx, j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetOrg)), c) || j.fails != 0 || d.st.Files["org"].RejectedETag != "" {
		t.Errorf("a newer file after a refusal: failures %d, rejected %q", j.fails, d.st.Files["org"].RejectedETag)
	}
	if st := d.Status(); st.Files["org"].Source != asnSetOrg.latest || !st.Files["org"].Generated.Equal(t0.Add(90*24*time.Hour)) {
		t.Errorf("status %+v", st.Files["org"])
	}
}

// TestASNDownloadLoop runs the schedule on a fake clock: a broker with
// fresh files and no network makes no request for half a day; then it
// tries, fails, and backs off, one request at a time and warning once.
func TestASNDownloadLoop(t *testing.T) {
	f := newDLFixture(t)
	installFresh(t, f)
	synctest.Test(t, func(t *testing.T) {
		// The bubble's clock starts in 2000: date the last check an hour
		// before it.
		st, err := asnStore{dir: f.dir}.readState()
		if err != nil {
			t.Fatal(err)
		}
		st.Jobs[JobPrefixes].LastSuccess = time.Now().Add(-time.Hour)
		if err := (asnStore{dir: f.dir}).writeState(st); err != nil {
			t.Fatal(err)
		}
		net := &failTransport{}
		lc := &logCatcher{}
		cfg := f.cfg()
		cfg.Orgs = false
		d := newASNDownloader(cfg, slog.New(lc), &asnDownloadHooks{client: &http.Client{Transport: net}, randN: zeroRand}, nil)
		ctx, cancel := context.WithCancel(context.Background())
		stop := d.Start(ctx)
		defer cancel()

		time.Sleep(11 * time.Hour)
		synctest.Wait()
		if n := net.calls.Load(); n != 0 {
			t.Fatalf("%d requests from a broker with fresh files", n)
		}
		// The check is at this broker's slot (midnight, with no jitter)
		// half a day or more after the last: a day after the bubble starts.
		// Half an hour of failures follows, a minute apart.
		time.Sleep(13*time.Hour + 30*time.Minute)
		synctest.Wait()
		n := net.calls.Load()
		if n < 2 {
			t.Fatalf("%d requests a day after the last check", n)
		}
		if w := lc.linesWith(prefixFailWarn); len(w) != 1 {
			t.Errorf("%d failure warnings; want 1", len(w))
		}
		// With no jitter the backoff is the floor: a minute apart, one
		// request each (the IPv6 log is not tried after the IPv4 one fails).
		time.Sleep(time.Minute)
		synctest.Wait()
		if got := net.calls.Load(); got != n+1 {
			t.Errorf("a minute later %d requests, want %d", got, n+1)
		}
		stop()
	})
}

// TestASNDownloadNoNetworkStartup: with nothing on disk and no network the
// first attempt is a few minutes after startup, and the files are never
// fetched in parallel.
func TestASNDownloadNoNetworkStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The bubble's clock starts in 2000; the data is a day old by it.
		t0 := time.Now().Add(-24 * time.Hour)
		caida := asntest.NewCAIDA()
		caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 10, 64500)), t0)
		caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
		caida.SetOrg(gz(t, orgTestData), t0)
		dir := filepath.Join(t.TempDir(), "asn")
		cfg := Config{Prefixes: true, Orgs: true, Dir: dir, URLV4: "http://caida.test/v4",
			URLV6: "http://caida.test/v6", OrgURL: "http://caida.test/org"}
		var updates atomic.Int32
		dlog := &logCatcher{}
		defer func() {
			if t.Failed() {
				t.Logf("log: %q", dlog.lines)
			}
		}()
		d := newASNDownloader(cfg, slog.New(dlog),
			&asnDownloadHooks{client: &http.Client{Transport: asntest.HandlerTransport{Handler: caida}}, randN: maxRand},
			func() { updates.Add(1) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stop := d.Start(ctx)
		time.Sleep(asnStartupMin - time.Second)
		synctest.Wait()
		if len(caida.Requests()) != 0 {
			t.Fatal("fetched at startup")
		}
		time.Sleep(asnStartupSpread + time.Second)
		synctest.Wait()
		if got := len(caida.Requests()); got != 5 || updates.Load() != 2 {
			t.Errorf("%d requests, %d updates after the startup spread", got, updates.Load())
		}
		if caida.MaxInFlight() != 1 {
			t.Errorf("%d requests in flight at once", caida.MaxInFlight())
		}
		stop()
	})
}

const prefixFailWarn = "prefix-to-AS data download failed; going on"
