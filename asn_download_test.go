package ccbserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// fakeCAIDA serves the three dataset directories as CAIDA lays them out:
// /v4 and /v6 with a pfx2as-creation.log and dated files, /org with a
// latest.as-org2info.txt.gz. Files are served with http.ServeContent, which
// answers If-None-Match and If-Modified-Since as Apache does.
type fakeCAIDA struct {
	mu    sync.Mutex
	files map[string]fakeFile
	logs  map[string][]logEntry
	reqs  []fakeReq
	// override, if set, answers a request instead, when it returns true.
	override              func(w http.ResponseWriter, r *http.Request) bool
	inFlight, maxInFlight atomic.Int32
}

type fakeFile struct {
	data []byte
	mod  time.Time
}

type fakeReq struct {
	path, ifNoneMatch, ifModifiedSince, userAgent string
	status                                        int
}

func newFakeCAIDA() *fakeCAIDA {
	return &fakeCAIDA{files: map[string]fakeFile{}, logs: map[string][]logEntry{}}
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}

func (f *fakeCAIDA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if n := f.inFlight.Add(1); n > f.maxInFlight.Load() {
		f.maxInFlight.Store(n)
	}
	defer f.inFlight.Add(-1)
	sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
	f.mu.Lock()
	override := f.override
	file, ok := f.files[r.URL.Path]
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.reqs = append(f.reqs, fakeReq{r.URL.Path, r.Header.Get("If-None-Match"), r.Header.Get("If-Modified-Since"),
			r.Header.Get("User-Agent"), sw.code})
		f.mu.Unlock()
	}()
	if override != nil && override(sw, r) {
		return
	}
	if !ok {
		http.NotFound(sw, r)
		return
	}
	sum := sha256.Sum256(file.data)
	sw.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
	http.ServeContent(sw, r, r.URL.Path, file.mod, bytes.NewReader(file.data))
}

// requests returns the requests made since the last call.
func (f *fakeCAIDA) requests() []fakeReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.reqs
	f.reqs = nil
	return r
}

func (f *fakeCAIDA) setOverride(o func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	f.override = o
	f.mu.Unlock()
}

// publish adds a file to dataset dir ("v4" or "v6") and lists it in the
// directory's creation log.
func (f *fakeCAIDA) publish(dir string, seq int64, name string, data []byte, mod time.Time) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	rel := mod.UTC().Format("2006/01/") + name
	f.files["/"+dir+"/"+rel] = fakeFile{data, mod}
	f.logs[dir] = append(f.logs[dir], logEntry{seq, mod.Unix(), rel})
	var b strings.Builder
	b.WriteString("# Format: 1\n# Fields: seqnum timestamp path\n# ----\n")
	for _, e := range f.logs[dir] {
		fmt.Fprintf(&b, "%d\t%d\t%s\n", e.seq, e.time, e.path)
	}
	f.files["/"+dir+"/"+asnCreationLog] = fakeFile{[]byte(b.String()), mod}
	return rel
}

func (f *fakeCAIDA) setOrg(data []byte, mod time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files["/org/"+asnSetOrg.latest] = fakeFile{data, mod}
}

// prefixData makes a prefix-to-AS file of n prefixes of family "v4" or
// "v6", each originated by asn.
func prefixData(family string, n int, asn uint32) string {
	var b strings.Builder
	for i := range n {
		if family == "v4" {
			fmt.Fprintf(&b, "10.%d.%d.0\t24\t%d\n", i/256, i%256, asn)
		} else {
			fmt.Fprintf(&b, "2001:db8:%x::\t48\t%d\n", i, asn)
		}
	}
	return b.String()
}

// handlerTransport answers requests with a handler, in memory, so that a
// synctest bubble's clock can advance while it does.
type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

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
	t       *testing.T
	caida   *fakeCAIDA
	base    string
	dir     string
	updates atomic.Int32
	lc      *logCatcher
	hooks   *asnDownloadHooks
}

// newDLFixture serves a fakeCAIDA over a real HTTP server.
func newDLFixture(t *testing.T) *dlFixture {
	f := &dlFixture{t: t, caida: newFakeCAIDA(), dir: filepath.Join(t.TempDir(), ASNDownloadDirName), lc: &logCatcher{}}
	ts := httptest.NewServer(f.caida)
	t.Cleanup(ts.Close)
	f.base = ts.URL
	f.hooks = &asnDownloadHooks{randN: maxRand}
	return f
}

func (f *dlFixture) cfg() ASNDownload {
	return ASNDownload{Prefixes: true, Orgs: true, Dir: f.dir,
		URLV4: f.base + "/v4", URLV6: f.base + "/v6", OrgURL: f.base + "/org"}
}

func (f *dlFixture) downloader() *asnDownloader {
	return newASNDownloader(f.cfg(), slog.New(f.lc), f.hooks, func() { f.updates.Add(1) })
}

func (d *asnDownloader) job(name string) *asnJob {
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
	v4a := gz(t, prefixData("v4", 100, 64500))
	v6a := gz(t, prefixData("v6", 50, 64500))
	p4 := f.caida.publish("v4", 1, "routeviews-rv2-20261210-1200.pfx2as.gz", v4a, t0)
	f.caida.publish("v6", 1, "routeviews-rv6-20261210-1200.pfx2as.gz", v6a, t0)
	d := f.downloader()
	j := d.job(asnJobPrefixes)
	ctx := context.Background()

	d.attempt(ctx, j)
	checkFirstRequests(t, f.caida.requests(), []string{"/v4/" + asnCreationLog, "/v4/" + p4, "/v6/" + asnCreationLog,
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
	st := dlStatus(d, asnJobPrefixes)
	if st.lastSuccess.IsZero() || st.lastAttempt.IsZero() {
		t.Errorf("status %+v", st)
	}

	// Nothing new: the logs are asked for conditionally, and that is all.
	d.attempt(ctx, j)
	checkConditionalOnly(t, f.caida.requests())
	if f.updates.Load() != 1 {
		t.Error("an unchanged dataset triggered a reload")
	}

	// A newer IPv4 file.
	t1 := t0.Add(24 * time.Hour)
	v4b := gz(t, prefixData("v4", 120, 64501))
	p4b := f.caida.publish("v4", 2, "routeviews-rv2-20261211-1200.pfx2as.gz", v4b, t1)
	d.attempt(ctx, j)
	reqs := f.caida.requests()
	if len(reqs) != 3 || reqs[1].path != "/v4/"+p4b {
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
	if st := dlStatus(d2, asnJobPrefixes); st.lastSuccess.IsZero() {
		t.Error("last success lost on restart")
	}
}

func dlStatus(d *asnDownloader, job string) asnJobStatus { return d.status().jobs[job] }

// checkFirstRequests: a first check fetches want, unconditionally, naming
// the software and not the host.
func checkFirstRequests(t *testing.T, reqs []fakeReq, want []string) {
	t.Helper()
	var paths []string
	host, _ := os.Hostname()
	for _, r := range reqs {
		paths = append(paths, r.path)
		if r.ifNoneMatch != "" || r.ifModifiedSince != "" {
			t.Errorf("first fetch of %s was conditional", r.path)
		}
		if r.userAgent != asnUserAgent() || !strings.HasPrefix(r.userAgent, "htc-ccb") || !strings.Contains(r.userAgent, asnProjectURL) {
			t.Errorf("User-Agent %q", r.userAgent)
		}
		if host != "" && strings.Contains(r.userAgent, host) {
			t.Errorf("User-Agent %q names the host", r.userAgent)
		}
	}
	if !slices.Equal(paths, want) {
		t.Fatalf("requests %q, want %q", paths, want)
	}
}

// checkConditionalOnly: a check with nothing new asks for each creation log
// conditionally, is answered 304, and asks for nothing else.
func checkConditionalOnly(t *testing.T, reqs []fakeReq) {
	t.Helper()
	if len(reqs) != 2 {
		t.Fatalf("requests with nothing new: %+v", reqs)
	}
	for _, r := range reqs {
		if !strings.HasSuffix(r.path, asnCreationLog) || r.ifNoneMatch == "" || r.ifModifiedSince == "" ||
			r.status != http.StatusNotModified {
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
	good := gz(t, prefixData("v4", 100, 64500))
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"not a pfx2as file", []byte("<html><body>Service unavailable</body></html>\n")},
		{"wrong family", gz(t, prefixData("v6", 100, 64500))},
		{"collapse", gz(t, prefixData("v4", 49, 64500))},
		{"gzip inside gzip", gz(t, string(gz(t, prefixData("v4", 100, 64500))))},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newDLFixture(t)
			f.caida.publish("v4", 1, "a.pfx2as.gz", good, t0)
			f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
			d := f.downloader()
			j := d.job(asnJobPrefixes)
			ctx := context.Background()
			d.attempt(ctx, j)
			f.caida.requests()
			rel := f.caida.publish("v4", 2, "b.pfx2as.gz", c.data, t0.Add(24*time.Hour))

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
			f.caida.requests()

			d.attempt(ctx, j)
			for _, r := range f.caida.requests() {
				if strings.HasSuffix(r.path, rel) {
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
		f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v6", 100, 64500)), t0)
		f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
		d := f.downloader()
		d.attempt(context.Background(), d.job(asnJobPrefixes))
		if fileExists(d.store.current(asnSetV4)) || !fileExists(d.store.current(asnSetV6)) {
			t.Error("an IPv6 file was installed as the IPv4 one, or the IPv6 one was not installed")
		}
	})

	// Just over half is accepted.
	f := newDLFixture(t)
	f.caida.publish("v4", 1, "a.pfx2as.gz", good, t0)
	f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
	d := f.downloader()
	d.attempt(context.Background(), d.job(asnJobPrefixes))
	half := gz(t, prefixData("v4", 50, 64500))
	f.caida.publish("v4", 2, "b.pfx2as.gz", half, t0.Add(time.Hour))
	d.attempt(context.Background(), d.job(asnJobPrefixes))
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
			f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 10, 64500)), t0)
			f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
			f.caida.setOverride(func(w http.ResponseWriter, r *http.Request) bool {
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
			j := d.job(asnJobPrefixes)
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
			if reqs := f.caida.requests(); c.retry && len(reqs) != map[bool]int{true: 2, false: 1}[c.shortBody] {
				t.Errorf("a retryable failure went on to other requests: %+v", reqs)
			}
			if !c.retry && len(f.caida.requests()) != 0 {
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
	f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 10, 64500)), t0)
	f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
	f.caida.setOverride(func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	})
	d := f.downloader()
	j := d.job(asnJobPrefixes)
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
	if j2 := d2.job(asnJobPrefixes); j2.fails != 12 || time.Until(j2.next) < asnRetryCap-time.Minute {
		t.Errorf("after a restart: %d failures, next in %v; want 12 and the capped backoff", j2.fails, time.Until(j2.next))
	}
	f.caida.setOverride(nil)
	d.attempt(context.Background(), j)
	if j.fails != 0 || d.jobState(j).Failures != 0 || len(f.lc.linesWith("prefix-to-AS data download succeeded after failures")) != 1 {
		t.Errorf("a success did not reset the backoff: %d failures", j.fails)
	}
}

func TestASNBackoffAndSlot(t *testing.T) {
	d := &asnDownloader{randN: zeroRand}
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
	f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 100, 64500)), t0)
	f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
	f.caida.setOrg(gz(t, orgTestData), t0)
	d := f.downloader()
	for _, j := range d.jobs {
		d.attempt(context.Background(), j)
		if j.fails != 0 {
			t.Fatalf("%s: setup download failed: %q", j.name, f.lc.lines)
		}
	}
	f.caida.requests()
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
	if j := d.job(asnJobPrefixes); j.next.Sub(now) > asnStartupMin+time.Second {
		t.Errorf("damaged files, but the first attempt is in %v", j.next.Sub(now))
	}
	if j := d.job(asnJobOrgs); j.next.Sub(now) < time.Hour {
		t.Errorf("the organizations file is intact, but is fetched in %v", j.next.Sub(now))
	}

	// Stale: checked more than an interval ago.
	st, err := d.store.readState()
	if err != nil {
		t.Fatal(err)
	}
	st.Jobs[asnJobOrgs].LastSuccess = time.Now().Add(-8 * 24 * time.Hour)
	// A run of failures: no sooner than a backoff after the last attempt.
	st.Jobs[asnJobPrefixes].Failures = 6
	st.Jobs[asnJobPrefixes].LastAttempt = time.Now().Add(-time.Minute)
	if err := d.store.writeState(st); err != nil {
		t.Fatal(err)
	}
	f.hooks.randN = maxRand
	d = f.downloader()
	now = time.Now()
	if j := d.job(asnJobOrgs); j.next.Sub(now) > asnStartupMin+asnStartupSpread {
		t.Errorf("stale organizations file fetched in %v", j.next.Sub(now))
	}
	if j := d.job(asnJobPrefixes); j.next.Sub(now) < 150*time.Minute || j.fails != 6 {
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
	f.caida.setOrg(a, t0)
	d := f.downloader()
	j := d.job(asnJobOrgs)
	ctx := context.Background()
	d.attempt(ctx, j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetOrg)), a) || f.updates.Load() != 1 {
		t.Fatal("not installed")
	}
	reqs := f.caida.requests()
	if len(reqs) != 1 || reqs[0].ifNoneMatch != "" {
		t.Fatalf("requests %+v", reqs)
	}

	d.attempt(ctx, j)
	reqs = f.caida.requests()
	if len(reqs) != 1 || reqs[0].ifNoneMatch == "" || reqs[0].ifModifiedSince == "" || reqs[0].status != http.StatusNotModified {
		t.Fatalf("second check %+v: want conditional and 304", reqs)
	}

	b := gz(t, orgFile(64500, 120))
	f.caida.setOrg(b, t0.Add(30*24*time.Hour))
	d.attempt(ctx, j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetOrg)), b) || !bytes.Equal(readFile(t, d.store.prev(asnSetOrg)), a) {
		t.Fatal("new file not installed with the old kept")
	}

	bad := gz(t, orgFile(64500, 10)) // a collapse
	f.caida.setOrg(bad, t0.Add(60*24*time.Hour))
	f.caida.requests()
	d.attempt(ctx, j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetOrg)), b) || j.fails != 1 {
		t.Fatal("a collapsed file was installed")
	}
	f.caida.requests()
	d.attempt(ctx, j)
	reqs = f.caida.requests()
	if len(reqs) != 1 || reqs[0].status != http.StatusNotModified || reqs[0].ifNoneMatch != d.st.Files["org"].RejectedETag ||
		reqs[0].ifModifiedSince != "" {
		t.Errorf("after a refusal %+v: want If-None-Match naming the refused copy alone, answered 304", reqs)
	}
	if j.fails != 2 {
		t.Errorf("failures %d while the server still has the refused file; want 2", j.fails)
	}
	// A newer file ends the wait.
	c := gz(t, orgFile(64500, 130))
	f.caida.setOrg(c, t0.Add(90*24*time.Hour))
	d.attempt(ctx, j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetOrg)), c) || j.fails != 0 || d.st.Files["org"].RejectedETag != "" {
		t.Errorf("a newer file after a refusal: failures %d, rejected %q", j.fails, d.st.Files["org"].RejectedETag)
	}
	if st := d.status(); st.files["org"].source != asnSetOrg.latest || !st.files["org"].generated.Equal(t0.Add(90*24*time.Hour)) {
		t.Errorf("status %+v", st.files["org"])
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
		st.Jobs[asnJobPrefixes].LastSuccess = time.Now().Add(-time.Hour)
		if err := (asnStore{dir: f.dir}).writeState(st); err != nil {
			t.Fatal(err)
		}
		net := &failTransport{}
		lc := &logCatcher{}
		cfg := f.cfg()
		cfg.Orgs = false
		d := newASNDownloader(cfg, slog.New(lc), &asnDownloadHooks{client: &http.Client{Transport: net}, randN: zeroRand}, nil)
		ctx, cancel := context.WithCancel(context.Background())
		stop := d.start(ctx)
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
		caida := newFakeCAIDA()
		caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 10, 64500)), t0)
		caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
		caida.setOrg(gz(t, orgTestData), t0)
		dir := filepath.Join(t.TempDir(), "asn")
		cfg := ASNDownload{Prefixes: true, Orgs: true, Dir: dir, URLV4: "http://caida.test/v4",
			URLV6: "http://caida.test/v6", OrgURL: "http://caida.test/org"}
		var updates atomic.Int32
		dlog := &logCatcher{}
		defer func() {
			if t.Failed() {
				t.Logf("log: %q", dlog.lines)
			}
		}()
		d := newASNDownloader(cfg, slog.New(dlog),
			&asnDownloadHooks{client: &http.Client{Transport: handlerTransport{caida}}, randN: maxRand},
			func() { updates.Add(1) })
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		stop := d.start(ctx)
		time.Sleep(asnStartupMin - time.Second)
		synctest.Wait()
		if len(caida.requests()) != 0 {
			t.Fatal("fetched at startup")
		}
		time.Sleep(asnStartupSpread + time.Second)
		synctest.Wait()
		if got := len(caida.requests()); got != 5 || updates.Load() != 2 {
			t.Errorf("%d requests, %d updates after the startup spread", got, updates.Load())
		}
		if caida.maxInFlight.Load() != 1 {
			t.Errorf("%d requests in flight at once", caida.maxInFlight.Load())
		}
		stop()
	})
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

const prefixFailWarn = "prefix-to-AS data download failed; the broker goes on"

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
	st := asnStore{dir: f.dir}
	for _, ds := range []asnDataset{asnSetV4, asnSetOrg} {
		if err := os.Rename(st.current(ds), st.prev(ds)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(st.current(ds), []byte("<html>oops</html>\n"), 0o644); err != nil {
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
	if next := adInt(t, ad, "CCBASNDownloadNextAttempt"); next > time.Now().Add(asnStartupMin+asnStartupSpread).Unix() {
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
		caida := newFakeCAIDA()
		caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 10, 64500)), t0)
		caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
		caida.setOrg(gz(t, "# format: aut|org_id\n64500|EX\n# format: org_id|org_name|country\nEX|Example Org|US\n"), t0)
		dir := filepath.Join(t.TempDir(), "asn")
		l := downloadLimits(dir, poolClass)
		l.BanMode = BanEnforce
		lc := &logCatcher{}
		j := &fakeJournal{}
		srv, err := New(Config{PublicAddress: "127.0.0.1:9618", Security: plaintextSec(), Limits: l,
			Logger: slog.New(lc), LockoutJournal: j,
			asnHooks: &asnDownloadHooks{client: &http.Client{Transport: handlerTransport{caida}}, randN: zeroRand}})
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
		time.Sleep(asnStartupMin + time.Second)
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
