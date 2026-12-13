package ccbserver

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func gzBest(t *testing.T, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, _ := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// bigCommentStream returns a multi-member gzip stream that decompresses to
// one valid IPv4 line followed by more than maxASNExpandedBytes of comment
// lines. It is cheap to build: one 64 MiB member, repeated.
func bigCommentStream(t *testing.T) []byte {
	t.Helper()
	line := "#" + strings.Repeat("x", 1022) + "\n"
	block := []byte(strings.Repeat(line, (64<<20)/len(line)))
	member := gzBest(t, block)
	var s bytes.Buffer
	s.Write(gzBest(t, []byte("10.0.0.0\t24\t64500\n")))
	for total := 0; total <= maxASNExpandedBytes; total += len(block) {
		s.Write(member)
	}
	return s.Bytes()
}

// TestASNVerifyBoundsNestedGzip: verifyPrefixFile bounds the decompressed
// size at maxASNExpandedBytes. The parser it feeds decompresses a stream
// that starts as gzip does, so a gzip inside the gzip must be refused before
// it gets there, or it is decompressed with no bound at all.
func TestASNVerifyBoundsNestedGzip(t *testing.T) {
	if testing.Short() {
		t.Skip("decompresses over 1 GiB")
	}
	inner := bigCommentStream(t)
	dir := t.TempDir()

	// Control: the stream compressed once is refused, as intended.
	single := filepath.Join(dir, "single.gz")
	if err := os.WriteFile(single, inner, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPrefixFile(single, "v4"); !errors.Is(err, errTooLarge) {
		t.Fatalf("control: single gzip over the bound: err = %v, want errTooLarge", err)
	}

	// The same stream gzipped again: the bound sees only the outer layer.
	nested := filepath.Join(dir, "nested.gz")
	if err := os.WriteFile(nested, gzBest(t, inner), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := verifyPrefixFile(nested, "v4"); !errors.Is(err, errTooLarge) && !errors.Is(err, errNestedGzip) {
		t.Errorf("nested gzip decompressing past %d bytes was accepted: %d prefixes, err %v", maxASNExpandedBytes, n, err)
	}
}

// TestInsideMatchesOutboundNextHops: htc-ccb sets only
// Config.OutboundNextHops; newBroker (at startup) and reloadLimits (on
// reconfig, through Server.Inside) must agree that such a broker is inside,
// or the download it starts without turns on at its first reconfig.
func TestInsideMatchesOutboundNextHops(t *testing.T) {
	for name, c := range map[string]Config{
		"next hops": {OutboundNextHops: []string{"ccb.example.org:9618"}},
		"next hop":  {OutboundNextHop: "ccb.example.org:9618"},
		"upstream":  {Upstream: &UpstreamConfig{}},
	} {
		s := &Server{cfg: c}
		if !s.Inside() || !c.Inside() {
			t.Errorf("%s: not inside", name)
		}
	}
	if (&Server{}).Inside() {
		t.Error("a broker with no next hop or upstream is inside")
	}
}

// TestASNWaitSurvivesRestart: after a 429 with Retry-After, or a 4xx that
// waits for the next scheduled check, a restarted broker keeps the wait.
func TestASNWaitSurvivesRestart(t *testing.T) {
	for _, c := range []struct {
		name    string
		status  int
		header  string
		minWait time.Duration
	}{
		{"429 Retry-After 2h", http.StatusTooManyRequests, "7200", 2 * time.Hour},
		{"404 waits for the scheduled check", http.StatusNotFound, "", 12 * time.Hour},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newDLFixture(t)
			f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 10, 64500)), t0)
			f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
			f.caida.setOverride(func(w http.ResponseWriter, _ *http.Request) bool {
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
			if got := j.next.Sub(before); got < c.minWait {
				t.Fatalf("precondition: next in %v, want at least %v", got, c.minWait)
			}
			// The broker restarts (maxRand: the latest first attempt).
			d2 := f.downloader()
			if got := d2.job(asnJobPrefixes).next.Sub(before); got < c.minWait {
				t.Errorf("after a restart the next attempt is in %v, want at least %v", got, c.minWait)
			}
		})
	}
}

// TestASNFutureLogTimeDoesNotPinTheDataset: a creation-log line with a
// far-future timestamp is not taken, so it cannot make every real newer file
// look older than the one installed.
func TestASNFutureLogTimeDoesNotPinTheDataset(t *testing.T) {
	f := newDLFixture(t)
	f.hooks.randN = zeroRand
	f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
	f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 100, 64500)), t0)
	// A typo in the log: year 2286.
	f.caida.publish("v4", 2, "b.pfx2as.gz", gz(t, prefixData("v4", 100, 64501)), time.Unix(9999999999, 0))
	d := f.downloader()
	j := d.job(asnJobPrefixes)
	d.attempt(context.Background(), j)
	newer := gz(t, prefixData("v4", 100, 64502))
	f.caida.publish("v4", 3, "c.pfx2as.gz", newer, t0.Add(24*time.Hour))
	d.attempt(context.Background(), j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetV4)), newer) {
		t.Errorf("seq 3 (the newest) not installed after a seq-2 entry with a future time; state %+v", *d.fileState(asnSetV4))
	}
}

// TestASNOrgTransientDamageIsRetried: a response damaged in transit but
// framed correctly (an intercepting proxy, say) carries the real file's
// ETag. It must not be remembered as refused, or the real file would be
// answered 304 until it is replaced, months later.
func TestASNOrgTransientDamageIsRetried(t *testing.T) {
	f := newDLFixture(t)
	good := gz(t, orgTestData)
	f.caida.setOrg(good, t0)
	sum := sha256.Sum256(good)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	var n atomic.Int32
	f.caida.setOverride(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, asnSetOrg.latest) || n.Add(1) > 1 {
			return false
		}
		cut := good[:len(good)/2]
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Length", strconv.Itoa(len(cut)))
		_, _ = w.Write(cut)
		return true
	})
	d := f.downloader()
	j := d.job(asnJobOrgs)
	d.attempt(context.Background(), j) // damaged: retried
	if j.fails != 1 || d.st.Files["org"].RejectedETag != "" {
		t.Fatalf("damaged file: failures %d, remembered as refused %q", j.fails, d.st.Files["org"].RejectedETag)
	}
	if w := time.Until(j.next); w > asnRetryBase {
		t.Errorf("damage in transit waits %v; want a retry with backoff", w)
	}
	d.attempt(context.Background(), j) // the server now has the intact file
	if !fileExists(d.store.current(asnSetOrg)) {
		t.Errorf("intact file never fetched after a damaged response with its ETag; failures now %d, requests %+v",
			j.fails, f.caida.requests())
	}
}

// TestASNPrefixTransientDamageIsRetried: a prefix-to-AS file cut short or
// with trailing garbage, framed as complete, is damage in transit: retried
// with backoff, not remembered, and installed once it arrives intact.
func TestASNPrefixTransientDamageIsRetried(t *testing.T) {
	good := gz(t, prefixData("v4", 100, 64500))
	for name, bad := range map[string][]byte{
		"truncated gzip":    good[:len(good)-8],
		"gzip then garbage": append(slices.Clone(good), []byte("junk")...),
	} {
		t.Run(name, func(t *testing.T) {
			f := newDLFixture(t)
			rel := f.caida.publish("v4", 1, "a.pfx2as.gz", good, t0)
			f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
			var n atomic.Int32
			f.caida.setOverride(func(w http.ResponseWriter, r *http.Request) bool {
				if !strings.HasSuffix(r.URL.Path, rel) || n.Add(1) > 1 {
					return false
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(bad)))
				_, _ = w.Write(bad)
				return true
			})
			d := f.downloader()
			j := d.job(asnJobPrefixes)
			d.attempt(context.Background(), j)
			if j.fails != 1 || d.st.Files["v4"].Rejected != "" || fileExists(d.store.current(asnSetV4)) {
				t.Fatalf("damaged file: failures %d, rejected %q", j.fails, d.st.Files["v4"].Rejected)
			}
			if w := time.Until(j.next); w > asnRetryBase {
				t.Errorf("damage in transit waits %v; want a retry with backoff", w)
			}
			if len(f.lc.linesWith("prefix-to-AS data file refused")) != 0 {
				t.Error("damage in transit was logged as a refused file")
			}
			d.attempt(context.Background(), j)
			if !bytes.Equal(readFile(t, d.store.current(asnSetV4)), good) || j.fails != 0 {
				t.Errorf("the intact file was not installed on the retry (failures %d)", j.fails)
			}
		})
	}
}

// TestASNNestedGzipRefused: a gzip whose contents are another gzip is
// refused, without decompressing the inner one.
func TestASNNestedGzipRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nested.gz")
	if err := os.WriteFile(p, gz(t, string(gz(t, prefixData("v4", 10, 64500)))), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyPrefixFile(p, "v4"); !errors.Is(err, errNestedGzip) {
		t.Errorf("prefix file: err %v", err)
	}
	if _, err := verifyOrgFile(p); !errors.Is(err, errNestedGzip) {
		t.Errorf("organizations file: err %v", err)
	}
}

// TestASNAttemptRecordedFirst: the state file says an attempt is under way,
// counted as a failure with its backoff, before the first request goes out;
// the outcome replaces that.
func TestASNAttemptRecordedFirst(t *testing.T) {
	f := newDLFixture(t)
	f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 10, 64500)), t0)
	f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
	var seen *asnJobState
	f.caida.setOverride(func(http.ResponseWriter, *http.Request) bool {
		if seen == nil {
			st, err := asnStore{dir: f.dir}.readState()
			if err == nil && st.Jobs[asnJobPrefixes] != nil {
				c := *st.Jobs[asnJobPrefixes]
				seen = &c
			}
		}
		return false
	})
	d := f.downloader()
	j := d.job(asnJobPrefixes)
	before := time.Now()
	d.attempt(context.Background(), j)
	if seen == nil || seen.Failures != 1 || seen.LastAttempt.Before(before) || !seen.NotBefore.After(before) {
		t.Fatalf("state during the request: %+v; want the attempt recorded as a failure with a backoff", seen)
	}
	st, err := asnStore{dir: f.dir}.readState()
	if js := st.Jobs[asnJobPrefixes]; err != nil || js.Failures != 0 || !js.NotBefore.IsZero() || js.LastSuccess.Before(before) {
		t.Errorf("state after a success: %+v, %v", js, err)
	}
	// A restart after a crash mid-attempt waits the backoff.
	seen.LastAttempt = time.Now()
	st.Jobs[asnJobPrefixes] = seen
	st.Jobs[asnJobPrefixes].LastSuccess = time.Time{}
	if err := (asnStore{dir: f.dir}).writeState(st); err != nil {
		t.Fatal(err)
	}
	if d2 := f.downloader(); !d2.job(asnJobPrefixes).next.After(seen.NotBefore.Add(-time.Second)) {
		t.Errorf("after a crash mid-attempt, next in %v; want no sooner than the recorded backoff", time.Until(d2.job(asnJobPrefixes).next))
	}
}

// TestASNDownloadDirLock: while another process holds the directory, an
// attempt makes no request, is not a failure, and loads what that process
// installs; a process that finds the files checked by another within half
// an interval does not check them again.
func TestASNDownloadDirLock(t *testing.T) {
	f := newDLFixture(t)
	f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 10, 64500)), t0)
	f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
	d := f.downloader()
	if err := d.prepareDir(); err != nil {
		t.Fatal(err)
	}
	held, err := lockASNDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	j := d.job(asnJobPrefixes)
	d.attempt(context.Background(), j)
	if n := len(f.caida.requests()); n != 0 || j.fails != 0 || f.updates.Load() != 1 || time.Until(j.next) < time.Hour {
		t.Errorf("with the directory held: %d requests, %d failures, %d reloads, next in %v", n, j.fails,
			f.updates.Load(), time.Until(j.next))
	}
	if len(f.lc.linesWith("another process is downloading the ASN data")) != 1 {
		t.Errorf("logs %q", f.lc.lines)
	}
	_ = held.Close()

	d.attempt(context.Background(), j)
	if !fileExists(d.store.current(asnSetV4)) {
		t.Fatal("not downloaded once the lock was released")
	}
	f.caida.requests()
	// Another broker sharing the directory.
	other := f.downloader()
	other.st.Jobs[asnJobPrefixes].LastSuccess = time.Time{} // it has not checked itself
	oj := other.job(asnJobPrefixes)
	other.attempt(context.Background(), oj)
	if n := len(f.caida.requests()); n != 0 || time.Until(oj.next) < time.Hour {
		t.Errorf("a broker sharing a freshly checked directory made %d requests; next in %v", n, time.Until(oj.next))
	}
}

// TestASNDownloadDirSafety: the broker does not download into a directory
// that is a symbolic link, or that its group or others can write; one it
// creates is not left group-writable by the umask.
func TestASNDownloadDirSafety(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{link, open} {
		f := newDLFixture(t)
		f.dir = dir
		f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 10, 64500)), t0)
		d := f.downloader()
		j := d.job(asnJobPrefixes)
		d.attempt(context.Background(), j)
		var de *asnDirError
		if n := len(f.caida.requests()); n != 0 || j.fails != 1 || time.Until(j.next) < 12*time.Hour {
			t.Errorf("%s: %d requests, %d failures, next in %v", filepath.Base(dir), n, j.fails, time.Until(j.next))
		}
		if !errors.As(d.prepareDir(), &de) {
			t.Errorf("%s: not refused", filepath.Base(dir))
		}
	}
	if err := (ASNDownload{Prefixes: true, Dir: "relative/dir"}).validate(); err == nil {
		t.Error("a relative download directory was accepted")
	}
	for name, cfg := range map[string]map[string]string{
		"relative dir knob": {"CCB_LIMIT_ASN_DOWNLOAD_DIR": "asn"},
	} {
		if _, err := LimitsFromConfig(mapConfig(cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A relative SPOOL turns the default download off rather than failing.
	if l, err := LimitsFromConfig(mapConfig(map[string]string{"SPOOL": "spool"})); err != nil || l.ASNDownload.Prefixes {
		t.Errorf("relative SPOOL: %+v, %v", l.ASNDownload, err)
	}
}

// TestServerLoadsSourcesIndependently: with CCB_LIMIT_ASN_FILES and the
// download together, a missing file of the administrator's does not keep
// the downloaded data out, nor the reverse.
func TestServerLoadsSourcesIndependently(t *testing.T) {
	f := newDLFixture(t)
	installFresh(t, f)
	l := downloadLimits(f.dir, poolClass)
	l.ASNFiles = []string{filepath.Join(t.TempDir(), "missing")}
	srv, lc, err := asnServer(t, l)
	if err != nil {
		t.Fatal(err)
	}
	if classOf(srv, "10.0.0.1") != "POOL" {
		t.Error("a missing file of the administrator's kept the downloaded data out")
	}
	if w := lc.linesWith("prefix-to-AS files did not all load; using the ones that did"); len(w) != 1 {
		t.Errorf("logs %q", lc.lines)
	}
	if adInt(t, statsAd(srv), "CCBASNTableLoadFailures") != 1 {
		t.Error("the partial load was not counted")
	}

	// The reverse: the downloads do not load, the administrator's file does.
	admin := filepath.Join(t.TempDir(), "admin")
	writeDataFile(t, admin, []byte("198.51.100.0\t24\t64500\n"), t0)
	dir := filepath.Join(t.TempDir(), "asn")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asnStore{dir: dir}.current(asnSetV4), []byte("garbage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l = downloadLimits(dir, poolClass)
	l.ASNFiles = []string{admin}
	if srv, _, err = asnServer(t, l); err != nil || classOf(srv, "198.51.100.1") != "POOL" {
		t.Errorf("a broken download kept the administrator's file out (%v)", err)
	}
}

// TestASNRecheck: a downloaded file that stops loading brings the next
// check forward, unless the job is backing off.
func TestASNRecheck(t *testing.T) {
	f := newDLFixture(t)
	installFresh(t, f)
	f.hooks.randN = maxRand
	d := f.downloader()
	j := d.job(asnJobPrefixes)
	if time.Until(j.next) < time.Hour {
		t.Fatalf("precondition: next in %v", time.Until(j.next))
	}
	d.recheck(asnJobPrefixes)
	if w := time.Until(j.next); w > asnStartupMin+asnStartupSpread {
		t.Errorf("after a recheck the next attempt is in %v", w)
	}
	select {
	case <-d.wake:
	default:
		t.Error("the schedule was not woken")
	}
	j.fails, j.next = 3, time.Now().Add(5*time.Hour)
	d.recheck(asnJobPrefixes)
	if time.Until(j.next) < 4*time.Hour {
		t.Error("a recheck cut a backoff short")
	}
}

// TestASNOlderBySequence: from the directory the installed file came from,
// a higher sequence number is newer whatever its time says -- a state file
// that recorded a bad far-future time does not pin the dataset -- and a
// lower one is older.
func TestASNOlderBySequence(t *testing.T) {
	f := newDLFixture(t)
	f.caida.publish("v4", 1, "a.pfx2as.gz", gz(t, prefixData("v4", 10, 64500)), t0)
	f.caida.publish("v6", 1, "a6.pfx2as.gz", gz(t, prefixData("v6", 10, 64500)), t0)
	d := f.downloader()
	j := d.job(asnJobPrefixes)
	d.attempt(context.Background(), j)
	// The state file is what an attempt goes by.
	edit := func(fn func(fs *asnFileState)) {
		t.Helper()
		st, err := asnStore{dir: f.dir}.readState()
		if err != nil {
			t.Fatal(err)
		}
		fn(st.Files["v4"])
		if err := (asnStore{dir: f.dir}).writeState(st); err != nil {
			t.Fatal(err)
		}
	}
	edit(func(fs *asnFileState) { fs.Generated = 9999999999 })
	newer := gz(t, prefixData("v4", 10, 64501))
	f.caida.publish("v4", 2, "b.pfx2as.gz", newer, t0.Add(24*time.Hour))
	d.attempt(context.Background(), j)
	if !bytes.Equal(readFile(t, d.store.current(asnSetV4)), newer) {
		t.Fatal("a higher sequence number was taken for older")
	}
	// A mirror behind by one file: listed with a lower sequence number.
	edit(func(fs *asnFileState) { fs.Seq = 50 })
	f.caida.requests()
	f.caida.publish("v4", 3, "c.pfx2as.gz", gz(t, prefixData("v4", 10, 64502)), t0.Add(48*time.Hour))
	d.attempt(context.Background(), j)
	for _, r := range f.caida.requests() {
		if strings.HasSuffix(r.path, "c.pfx2as.gz") {
			t.Error("a file with a lower sequence number than the installed one was fetched")
		}
	}
}
