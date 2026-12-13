package ccbserver

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ASNDownload has the Server fetch the data its ASN lookups use, and keep
// it current: the RouteViews prefix-to-AS files (CAIDA's
// routeviews-prefix2as and routeviews6-prefix2as datasets), which classes
// with ASNs are matched against, and CAIDA's AS Organizations dataset, which
// log lines that name a source's ASNs use to name their holders.
//
// The files are kept in Dir, with the previous good copy of each, and with
// what is known about them in a state file, so a restarted broker loads them
// at once and does not fetch again while they are fresh. A broker that
// cannot reach the server keeps working on what it has, or without the data.
type ASNDownload struct {
	// Prefixes downloads the prefix-to-AS files; the table is built from
	// them and from Limits.ASNFiles.
	Prefixes bool
	// Orgs downloads the AS organizations file.
	Orgs bool
	// Dir is where the files go. Required when either is on; created if
	// its parent exists.
	Dir string
	// URLV4 and URLV6 are the prefix-to-AS dataset directories, each with
	// a pfx2as-creation.log listing its files. "" means CAIDA's.
	URLV4, URLV6 string
	// OrgURL is the AS organizations dataset directory, with a
	// latest.as-org2info.txt.gz. "" means CAIDA's.
	OrgURL string
	// Interval and OrgInterval are how often each is checked for a newer
	// file. 0 means DefaultASNPrefixInterval and DefaultASNOrgInterval;
	// less than MinASNDownloadInterval is refused.
	Interval, OrgInterval time.Duration
}

// The defaults for ASNDownload.
const (
	DefaultASNPrefixURLV4    = "https://publicdata.caida.org/datasets/routing/routeviews-prefix2as"
	DefaultASNPrefixURLV6    = "https://publicdata.caida.org/datasets/routing/routeviews6-prefix2as"
	DefaultASNOrgURL         = "https://publicdata.caida.org/datasets/as-organizations"
	DefaultASNPrefixInterval = 24 * time.Hour
	DefaultASNOrgInterval    = 7 * 24 * time.Hour
	MinASNDownloadInterval   = time.Hour
	// ASNDownloadDirName is the directory under SPOOL the daemon keeps
	// the files in when CCB_LIMIT_ASN_DOWNLOAD_DIR is unset.
	ASNDownloadDirName = "htc-ccb-asn"
)

// active reports whether anything is downloaded.
func (d ASNDownload) active() bool { return d.Prefixes || d.Orgs }

// withDefaults fills in the defaults.
func (d ASNDownload) withDefaults() ASNDownload {
	if d.URLV4 == "" {
		d.URLV4 = DefaultASNPrefixURLV4
	}
	if d.URLV6 == "" {
		d.URLV6 = DefaultASNPrefixURLV6
	}
	if d.OrgURL == "" {
		d.OrgURL = DefaultASNOrgURL
	}
	if d.Interval == 0 {
		d.Interval = DefaultASNPrefixInterval
	}
	if d.OrgInterval == 0 {
		d.OrgInterval = DefaultASNOrgInterval
	}
	d.URLV4 = strings.TrimRight(d.URLV4, "/")
	d.URLV6 = strings.TrimRight(d.URLV6, "/")
	d.OrgURL = strings.TrimRight(d.OrgURL, "/")
	return d
}

func (d ASNDownload) validate() error {
	if !d.active() {
		return nil
	}
	if !filepath.IsAbs(d.Dir) {
		return fmt.Errorf("ccbserver: downloading the ASN data needs an absolute directory to keep it in, not %q", d.Dir)
	}
	for _, iv := range []time.Duration{d.Interval, d.OrgInterval} {
		if iv != 0 && iv < MinASNDownloadInterval {
			return fmt.Errorf("ccbserver: an ASN download interval of %s is under the minimum of %s", iv, MinASNDownloadInterval)
		}
	}
	for _, u := range []string{d.URLV4, d.URLV6, d.OrgURL} {
		if u == "" {
			continue
		}
		if err := checkDownloadURL(u); err != nil {
			return err
		}
	}
	return nil
}

func checkDownloadURL(u string) error {
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || p.User != nil ||
		p.RawQuery != "" || p.Fragment != "" {
		return fmt.Errorf("ccbserver: ASN download URL %q: want an http or https URL of a directory, with no credentials or query", u)
	}
	return nil
}

func (d ASNDownload) describe() string {
	d = d.withDefaults()
	var parts []string
	if d.Prefixes {
		parts = append(parts, fmt.Sprintf("prefix-to-AS every %s from %s and %s", d.Interval, d.URLV4, d.URLV6))
	}
	if d.Orgs {
		parts = append(parts, fmt.Sprintf("AS organizations every %s from %s", d.OrgInterval, d.OrgURL))
	}
	return "asn download: " + strings.Join(parts, "; ") + "; kept in " + d.Dir
}

// A dataset is one file the downloader keeps.
type asnDataset struct {
	key  string // in the state file and the collector ad
	file string // in the directory
	// latest is the file fetched from the dataset directory, for a dataset
	// with no index; "" for a prefix-to-AS dataset, whose newest file is
	// found in its pfx2as-creation.log.
	latest string
}

var (
	asnSetV4  = asnDataset{key: "v4", file: "pfx2as-v4.gz"}
	asnSetV6  = asnDataset{key: "v6", file: "pfx2as-v6.gz"}
	asnSetOrg = asnDataset{key: "org", file: "as2org.gz", latest: "latest.as-org2info.txt.gz"}
)

const (
	asnCreationLog = "pfx2as-creation.log"
	asnStateFile   = "state.json"
	asnTempPattern = ".download-*.tmp"
)

// asnStore is the download directory.
type asnStore struct{ dir string }

func (s asnStore) current(ds asnDataset) string { return filepath.Join(s.dir, ds.file) }
func (s asnStore) prev(ds asnDataset) string {
	return filepath.Join(s.dir, strings.TrimSuffix(ds.file, ".gz")+".prev.gz")
}

// loadPaths returns the files of sets to load: each one's current file, or
// its previous one when there is no current. fallback is the same with the
// previous file in place of every current that has one, or nil if no
// current has one.
func (s asnStore) loadPaths(sets ...asnDataset) (primary, fallback []string) {
	differs := false
	for _, ds := range sets {
		cur, prev := s.current(ds), s.prev(ds)
		curOK, prevOK := fileExists(cur), fileExists(prev)
		switch {
		case curOK && prevOK:
			primary, fallback = append(primary, cur), append(fallback, prev)
			differs = true
		case curOK:
			primary, fallback = append(primary, cur), append(fallback, cur)
		case prevOK:
			primary, fallback = append(primary, prev), append(fallback, prev)
		}
	}
	if !differs {
		fallback = nil
	}
	return primary, fallback
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// asnState is what the downloader knows, kept in the directory's state file
// so that a restart keeps it.
type asnState struct {
	Jobs  map[string]*asnJobState  `json:"jobs,omitempty"`
	Files map[string]*asnFileState `json:"files,omitempty"`
}

type asnJobState struct {
	LastAttempt time.Time `json:"last_attempt,omitzero"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	Failures    int       `json:"failures,omitempty"`
	// NotBefore is when a failed job may next be attempted: the backoff,
	// a Retry-After, or the next scheduled check. Zero after a success.
	NotBefore time.Time `json:"not_before,omitzero"`
}

type asnFileState struct {
	// URL is the dataset directory the validators below came from.
	URL string `json:"url,omitempty"`

	// For a prefix-to-AS dataset: the creation log's validators, and the
	// newest file it listed.
	LogETag         string `json:"log_etag,omitempty"`
	LogLastModified string `json:"log_last_modified,omitempty"`
	NewestPath      string `json:"newest_path,omitempty"`
	NewestSeq       int64  `json:"newest_seq,omitempty"`
	NewestTime      int64  `json:"newest_time,omitempty"`

	// The file installed: where it came from, when it was made (the
	// creation log's time, or the server's Last-Modified), the server's
	// validators for it, its SHA-256, and how many records it has.
	Source       string    `json:"source,omitempty"`
	SourceURL    string    `json:"source_url,omitempty"`
	Seq          int64     `json:"seq,omitempty"`
	Generated    int64     `json:"generated,omitempty"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	SHA256       string    `json:"sha256,omitempty"`
	Records      int       `json:"records,omitempty"`
	Installed    time.Time `json:"installed,omitzero"`

	// A file that was downloaded and refused, so it is not downloaded
	// again: a prefix-to-AS file's path, or the organizations file's ETag.
	Rejected     string `json:"rejected,omitempty"`
	RejectedETag string `json:"rejected_etag,omitempty"`
	// DamagedSHA256 is the SHA-256 of the last download whose compressed
	// stream was damaged. The same bytes damaged twice are the server's
	// file, not the network: that file is refused.
	DamagedSHA256 string `json:"damaged_sha256,omitempty"`
}

func (s asnStore) readState() (asnState, error) {
	var st asnState
	data, err := os.ReadFile(filepath.Join(s.dir, asnStateFile))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return asnState{}, fmt.Errorf("%s: %w", filepath.Join(s.dir, asnStateFile), err)
	}
	return st, nil
}

func (s asnStore) writeState(st asnState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, asnTempPattern)
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := finishTemp(f); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, asnStateFile)); err != nil {
		return err
	}
	return syncDir(s.dir)
}

// finishTemp makes a written temporary file durable and readable to all:
// the data is public.
func finishTemp(f *os.File) error {
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	// Not every filesystem can sync a directory; the rename stands either
	// way.
	_ = d.Sync()
	return nil
}

// Download limits. A prefix-to-AS file is about 4 MB compressed and 25 MB
// not; the organizations file about 4 MB and 15 MB. The limits leave an
// order of magnitude and more of headroom.
const (
	maxASNLogBytes       = 1 << 20
	maxASNFileBytes      = 64 << 20
	maxASNExpandedBytes  = 512 << 20
	asnLogTimeout        = 2 * time.Minute
	asnFileTimeout       = 15 * time.Minute
	asnHeaderTimeout     = time.Minute
	asnMaxRedirects      = 5
	asnMaxRetryAfter     = 7 * 24 * time.Hour
	asnRetryBase         = 5 * time.Minute
	asnRetryCap          = 12 * time.Hour
	asnRetryMin          = time.Minute
	asnStartupMin        = time.Minute
	asnStartupSpread     = 10 * time.Minute
	asnSlotJitterMax     = time.Hour
	asnFailureLogEvery   = time.Hour
	asnMaxFutureSkew     = 48 * time.Hour // a creation-log entry dated further ahead is ignored
	asnLockFile          = ".lock"
	asnProjectURL        = "https://github.com/bbockelm/golang-ccb"
	asnModulePath        = "github.com/bbockelm/golang-ccb"
	asnCollapseDivisor   = 2 // a file with fewer than 1/2 the records of the one it replaces is refused
	asnJobPrefixes       = "prefixes"
	asnJobOrgs           = "orgs"
	asnDescribePrefixes  = "prefix-to-AS data"
	asnDescribeOrgs      = "AS organization data"
	asnDownloadUserAgent = "htc-ccb"
)

// asnUserAgent names the software and nothing else: no site, host or user.
func asnUserAgent() string {
	v := ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		if bi.Main.Path == asnModulePath {
			v = bi.Main.Version
		}
		for _, d := range bi.Deps {
			if d.Path == asnModulePath {
				v = d.Version
			}
		}
	}
	if v == "" || v == "(devel)" {
		return asnDownloadUserAgent + " (+" + asnProjectURL + ")"
	}
	return asnDownloadUserAgent + "/" + v + " (+" + asnProjectURL + ")"
}

// newASNHTTPClient honours the proxy environment (HTTPS_PROXY, HTTP_PROXY,
// NO_PROXY), bounds the wait for a response's headers, and refuses a
// redirect from https to anything else.
func newASNHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tr.ResponseHeaderTimeout = asnHeaderTimeout
	return &http.Client{Transport: tr, CheckRedirect: checkASNRedirect}
}

func checkASNRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= asnMaxRedirects {
		return fmt.Errorf("stopped after %d redirects", asnMaxRedirects)
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refusing a redirect from https to %s", req.URL.Redacted())
	}
	return nil
}

// asnHTTPError is a response other than 200 or 304.
type asnHTTPError struct {
	url        string
	code       int
	retryAfter time.Duration
}

func (e *asnHTTPError) Error() string {
	s := strings.TrimSpace(fmt.Sprintf("GET %s: %d %s", e.url, e.code, http.StatusText(e.code)))
	if e.retryAfter > 0 {
		s += fmt.Sprintf(" (retry after %s)", e.retryAfter)
	}
	return s
}

// asnContentError is a file the server sent that was refused. Fetching it
// again would fetch the same file, so it waits for the next scheduled check.
type asnContentError struct{ err error }

func (e *asnContentError) Error() string { return e.err.Error() }
func (e *asnContentError) Unwrap() error { return e.err }

// asnRetry says how to follow a failed attempt: retry with backoff (and
// no sooner than after), or wait for the next scheduled check.
func asnRetry(err error) (retry bool, after time.Duration) {
	var he *asnHTTPError
	if errors.As(err, &he) {
		switch {
		case he.code == http.StatusRequestTimeout, he.code == http.StatusTooManyRequests, he.code >= 500:
			return true, he.retryAfter
		}
		return false, he.retryAfter
	}
	var ce *asnContentError
	if errors.As(err, &ce) {
		return false, 0
	}
	var de *asnDirError
	if errors.As(err, &de) {
		return false, 0
	}
	// The network, damage in transit, or the local disk.
	return true, 0
}

// asnDirError is a download directory the broker will not write in: not a
// directory, or one others can write. It stands until an administrator
// fixes it, so it waits for the next scheduled check.
type asnDirError struct{ err error }

func (e *asnDirError) Error() string { return "download directory: " + e.err.Error() }
func (e *asnDirError) Unwrap() error { return e.err }

// errASNDirBusy is a download directory another process is downloading
// into.
var errASNDirBusy = errors.New("another process is downloading into the directory")

// asnDamaged reports whether a downloaded file failed verification because
// its compressed stream is damaged -- cut short, or corrupt -- rather than
// because a complete file has the wrong contents. Damage is what a dropped
// connection or a meddling proxy does, so it is retried, and the file is
// not remembered as refused.
func asnDamaged(err error) bool {
	var ce flate.CorruptInputError
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, gzip.ErrChecksum) ||
		errors.Is(err, gzip.ErrHeader) || errors.As(err, &ce)
}

// parseRetryAfter reads a Retry-After header: seconds, or an HTTP date.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var d time.Duration
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n <= 0 {
			return 0
		}
		if n > int64(asnMaxRetryAfter/time.Second) {
			return asnMaxRetryAfter
		}
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	}
	if d <= 0 {
		return 0
	}
	return min(d, asnMaxRetryAfter)
}

// asnJob is one schedule: the prefix-to-AS files together, or the
// organizations file.
type asnJob struct {
	name     string // in the state file
	what     string // in log lines
	sets     []asnDataset
	base     map[string]string // dataset key -> dataset directory URL
	interval time.Duration
	// phase is this broker's time of day (of week, for the weekly check)
	// for its scheduled checks, chosen at random when the downloader
	// starts, so that brokers do not all check at once.
	phase time.Duration
	next  time.Time
	// lastWarn is when a failure was last logged at warning level.
	lastWarn time.Time
	// fails counts consecutive failed attempts since the last success.
	fails int
}

// asnDownloadHooks replace the downloader's randomness and HTTP client in
// tests.
type asnDownloadHooks struct {
	client *http.Client
	// randN returns a uniform value in [0, n).
	randN func(n int64) int64
}

// asnDownloader runs the schedules, one attempt at a time.
type asnDownloader struct {
	cfg     ASNDownload
	store   asnStore
	client  *http.Client
	ua      string
	log     *slog.Logger
	randN   func(int64) int64
	updated func() // called, without blocking, after a file is installed

	// wake makes the schedule look again at when each job is due.
	wake chan struct{}

	mu   sync.Mutex
	st   asnState
	jobs []*asnJob
	// busyLogged: that another process is downloading into the
	// directory has been logged.
	busyLogged bool
}

func newASNDownloader(cfg ASNDownload, log *slog.Logger, hooks *asnDownloadHooks, updated func()) *asnDownloader {
	cfg = cfg.withDefaults()
	d := &asnDownloader{
		cfg:     cfg,
		store:   asnStore{dir: cfg.Dir},
		client:  newASNHTTPClient(),
		ua:      asnUserAgent(),
		log:     log,
		randN:   cryptoRandN,
		updated: updated,
		wake:    make(chan struct{}, 1),
	}
	if hooks != nil {
		if hooks.client != nil {
			d.client = hooks.client
		}
		if hooks.randN != nil {
			d.randN = hooks.randN
		}
	}
	st, err := d.store.readState()
	if err != nil {
		log.Warn("ASN download state not read; starting afresh", "error", err)
	}
	d.st = st
	if d.st.Jobs == nil {
		d.st.Jobs = map[string]*asnJobState{}
	}
	if d.st.Files == nil {
		d.st.Files = map[string]*asnFileState{}
	}
	if cfg.Prefixes {
		d.jobs = append(d.jobs, &asnJob{name: asnJobPrefixes, what: asnDescribePrefixes,
			sets: []asnDataset{asnSetV4, asnSetV6}, base: map[string]string{"v4": cfg.URLV4, "v6": cfg.URLV6},
			interval: cfg.Interval})
	}
	if cfg.Orgs {
		d.jobs = append(d.jobs, &asnJob{name: asnJobOrgs, what: asnDescribeOrgs,
			sets: []asnDataset{asnSetOrg}, base: map[string]string{"org": cfg.OrgURL},
			interval: cfg.OrgInterval})
	}
	now := time.Now()
	for _, j := range d.jobs {
		j.phase = time.Duration(d.randN(int64(j.interval)))
		j.fails = d.jobState(j).Failures
		j.next = d.firstAttempt(j, now)
	}
	return d
}

func cryptoRandN(n int64) int64 {
	if n <= 0 {
		return 0
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return int64(binary.LittleEndian.Uint64(b[:]) % uint64(n))
}

func (d *asnDownloader) jobState(j *asnJob) *asnJobState {
	js := d.st.Jobs[j.name]
	if js == nil {
		js = &asnJobState{}
		d.st.Jobs[j.name] = js
	}
	return js
}

func (d *asnDownloader) fileState(ds asnDataset) *asnFileState {
	fs := d.st.Files[ds.key]
	if fs == nil {
		fs = &asnFileState{}
		d.st.Files[ds.key] = fs
	}
	return fs
}

// installedOK reports whether ds's current file is the one the state file
// describes.
func (d *asnDownloader) installedOK(ds asnDataset, fs *asnFileState) bool {
	if fs.SHA256 == "" {
		return false
	}
	sum, err := fileSHA256(d.store.current(ds))
	return err == nil && sum == fs.SHA256
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// slot is this broker's first scheduled time for j at or after t, plus a
// jitter of up to an hour (a twenty-fourth of the interval, if less).
func (d *asnDownloader) slot(j *asnJob, t time.Time) time.Time {
	s := t.Truncate(j.interval).Add(j.phase)
	for s.Before(t) {
		s = s.Add(j.interval)
	}
	return s.Add(time.Duration(d.randN(int64(min(j.interval/24, asnSlotJitterMax)))))
}

// backoff is the wait before retry n (1 for the first): exponential with
// full jitter, from asnRetryBase doubling to asnRetryCap, and never under
// asnRetryMin.
func (d *asnDownloader) backoff(n int) time.Duration {
	ceil := asnRetryCap
	if n < 1 {
		n = 1
	}
	if n <= 20 {
		ceil = min(asnRetryBase<<(n-1), asnRetryCap)
	}
	return max(time.Duration(d.randN(int64(ceil))), asnRetryMin)
}

// firstAttempt schedules j when the downloader starts. Files that are on
// disk, intact and checked within the interval are not fetched until the
// broker's next scheduled check; otherwise the first attempt is a few
// minutes after startup, and no sooner than a backoff after the last failed
// attempt, so that a broker restarting in a loop does not fetch in a loop.
func (d *asnDownloader) firstAttempt(j *asnJob, now time.Time) time.Time {
	js := d.jobState(j)
	fresh := !js.LastSuccess.IsZero() && !js.LastSuccess.After(now) && now.Sub(js.LastSuccess) < j.interval
	for _, ds := range j.sets {
		fresh = fresh && d.installedOK(ds, d.fileState(ds))
	}
	var next time.Time
	if fresh {
		next = d.slot(j, maxTime(now, js.LastSuccess.Add(j.interval/2)))
	} else {
		next = now.Add(asnStartupMin + time.Duration(d.randN(int64(asnStartupSpread))))
		if js.Failures > 0 && !js.LastAttempt.IsZero() && !js.LastAttempt.After(now) {
			next = maxTime(next, js.LastAttempt.Add(d.backoff(js.Failures)))
		}
	}
	// A wait the last attempt was told to keep (a Retry-After, or the
	// next scheduled check) outlives a restart. One implausibly far off --
	// a clock that was wrong when it was written -- is ignored.
	if nb := js.NotBefore; nb.After(next) && nb.Sub(now) <= 2*j.interval {
		next = nb
	}
	return next
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// start runs the schedules until ctx ends or the returned stop is called;
// stop waits for an attempt in flight to end.
func (d *asnDownloader) start(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

func (d *asnDownloader) run(ctx context.Context) {
	d.removeTemps()
	for {
		d.mu.Lock()
		var j *asnJob
		for _, c := range d.jobs {
			if j == nil || c.next.Before(j.next) {
				j = c
			}
		}
		d.mu.Unlock()
		if j == nil {
			return
		}
		t := time.NewTimer(time.Until(j.next))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-d.wake:
			t.Stop()
			continue
		case <-t.C:
		}
		d.attempt(ctx, j)
	}
}

// recheck brings job's next attempt forward to a few minutes from now,
// unless it is backing off: the files it installed no longer load.
func (d *asnDownloader) recheck(job string) {
	d.mu.Lock()
	for _, j := range d.jobs {
		if j.name != job || j.fails > 0 {
			continue
		}
		soon := time.Now().Add(asnStartupMin + time.Duration(d.randN(int64(asnStartupSpread))))
		if soon.Before(j.next) {
			j.next = soon
		}
	}
	d.mu.Unlock()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// removeTemps clears temporary files an interrupted attempt left.
func (d *asnDownloader) removeTemps() {
	m, _ := filepath.Glob(filepath.Join(d.store.dir, asnTempPattern))
	for _, p := range m {
		_ = os.Remove(p)
	}
}

// attempt checks j's datasets for newer files and installs them, then
// schedules j's next attempt. It holds the directory's lock throughout; if
// another process holds it, or checked within half an interval, it skips
// the check and loads what that process downloaded.
func (d *asnDownloader) attempt(ctx context.Context, j *asnJob) {
	if err := d.prepareDir(); err != nil {
		d.finish(j, err)
		return
	}
	lock, err := lockASNDir(d.store.dir)
	if errors.Is(err, errASNDirBusy) {
		d.skipBusy(j)
		return
	}
	if err != nil {
		d.finish(j, &asnDirError{err})
		return
	}
	defer func() { _ = lock.Close() }()
	if d.checkedElsewhere(j) {
		return
	}

	// The attempt counts as failed until it finishes, on disk: a broker
	// that dies part-way (out of memory verifying a file, say) restarts
	// into the backoff, not into another fetch a few minutes later.
	now := time.Now()
	d.mu.Lock()
	js := d.jobState(j)
	before := *js
	js.LastAttempt, js.Failures = now, j.fails+1
	js.NotBefore = now.Add(d.backoff(j.fails + 1))
	pending := d.cloneStateLocked()
	d.mu.Unlock()
	if err := d.store.writeState(pending); err != nil {
		d.log.Debug("ASN download state not saved", "dir", d.store.dir, "error", err)
	}

	changed, err := d.sync(ctx, j)
	if changed && d.updated != nil {
		d.updated()
	}
	if ctx.Err() != nil && err != nil {
		// Stopped, not failed: put the record back as it was.
		d.mu.Lock()
		before.LastAttempt = now
		*d.jobState(j) = before
		st := d.cloneStateLocked()
		d.mu.Unlock()
		_ = d.store.writeState(st)
		return
	}
	d.finish(j, err)
}

// finish records an attempt's outcome and schedules the next.
func (d *asnDownloader) finish(j *asnJob, err error) {
	now := time.Now()
	d.mu.Lock()
	js := d.jobState(j)
	js.LastAttempt = now
	if err == nil {
		if j.fails > 0 {
			d.log.Info(j.what+" download succeeded after failures", "failures", j.fails)
		}
		j.fails = 0
		js.LastSuccess = now
		js.NotBefore = time.Time{}
		j.next = d.slot(j, now.Add(j.interval/2))
	} else {
		j.fails++
		retry, after := asnRetry(err)
		// A Retry-After is honoured up to one interval.
		after = min(after, j.interval)
		if retry {
			j.next = now.Add(max(d.backoff(j.fails), after))
		} else {
			j.next = maxTime(d.slot(j, now.Add(j.interval/2)), now.Add(after))
		}
		js.NotBefore = j.next
		attrs := []any{"error", err, "consecutive_failures", j.fails,
			"next_attempt", j.next.UTC().Format(time.RFC3339)}
		if j.fails == 1 || now.Sub(j.lastWarn) >= asnFailureLogEvery {
			j.lastWarn = now
			d.log.Warn(j.what+" download failed; the broker goes on with the data it has", attrs...)
		} else {
			d.log.Debug(j.what+" download failed", attrs...)
		}
	}
	js.Failures = j.fails
	st := d.cloneStateLocked()
	d.mu.Unlock()
	if serr := d.store.writeState(st); serr != nil {
		// A failed attempt has been reported already, usually for the
		// same cause (a directory that cannot be created).
		if err != nil {
			d.log.Debug("ASN download state not saved", "dir", d.store.dir, "error", serr)
		} else {
			d.log.Warn("ASN download state not saved", "dir", d.store.dir, "error", serr)
		}
	}
}

// prepareDir creates the download directory if it is missing, and refuses
// one that is not safe to write in.
func (d *asnDownloader) prepareDir() error {
	dir := d.store.dir
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("creating the download directory: %w", err)
	}
	if err := checkASNDir(dir); err != nil {
		return &asnDirError{err}
	}
	return nil
}

// skipBusy is an attempt that found another process downloading into the
// directory: it loads what that process installs, and checks again at its
// next scheduled time. It is not a failure.
func (d *asnDownloader) skipBusy(j *asnJob) {
	d.mu.Lock()
	logged := d.busyLogged
	d.busyLogged = true
	j.next = d.slot(j, time.Now().Add(j.interval/2))
	d.mu.Unlock()
	msg := "another process is downloading the ASN data into this directory; this broker loads what it downloads"
	if logged {
		d.log.Debug(msg, "dir", d.store.dir)
	} else {
		d.log.Info(msg, "dir", d.store.dir)
	}
	if d.updated != nil {
		d.updated()
	}
}

// checkedElsewhere rereads the state file, which another process sharing
// the directory may have written, and reports whether that process checked
// j within half an interval. If so j is not checked now: its files are
// loaded, and it is scheduled from that check.
func (d *asnDownloader) checkedElsewhere(j *asnJob) bool {
	disk, err := d.store.readState()
	if err != nil {
		return false
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	mine := d.jobState(j).LastSuccess
	if disk.Jobs != nil {
		if theirs := disk.Jobs[j.name]; theirs != nil && theirs.LastSuccess.After(mine) &&
			!theirs.LastSuccess.After(now) && now.Sub(theirs.LastSuccess) < j.interval/2 {
			d.adoptLocked(disk)
			j.fails = 0
			j.next = d.slot(j, theirs.LastSuccess.Add(j.interval/2))
			if d.updated != nil {
				d.updated() // does not block
			}
			return true
		}
	}
	if d.adoptLocked(disk) && d.updated != nil {
		d.updated() // does not block
	}
	return false
}

// adoptLocked takes the state file's record of the files, which is what is
// on disk, keeping this process's own job records where the file has none.
// It reports whether that names a file other than the one this process
// last knew: another process installed it, and it should be loaded.
func (d *asnDownloader) adoptLocked(disk asnState) (changed bool) {
	for k, v := range disk.Files {
		if mine := d.st.Files[k]; mine == nil || mine.SHA256 != v.SHA256 {
			changed = changed || v.SHA256 != ""
		}
		c := *v
		d.st.Files[k] = &c
	}
	for k, v := range disk.Jobs {
		if mine := d.st.Jobs[k]; mine == nil || v.LastSuccess.After(mine.LastSuccess) {
			c := *v
			d.st.Jobs[k] = &c
		}
	}
	return changed
}

func (d *asnDownloader) cloneStateLocked() asnState {
	st := asnState{Jobs: map[string]*asnJobState{}, Files: map[string]*asnFileState{}}
	for k, v := range d.st.Jobs {
		c := *v
		st.Jobs[k] = &c
	}
	for k, v := range d.st.Files {
		c := *v
		st.Files[k] = &c
	}
	return st
}

// sync brings j's datasets up to date. It stops at the first error a retry
// may cure, and goes on past one that only the next scheduled check may.
func (d *asnDownloader) sync(ctx context.Context, j *asnJob) (changed bool, err error) {
	var errs []error
	for _, ds := range j.sets {
		var c bool
		var e error
		if ds.latest != "" {
			c, e = d.syncLatest(ctx, ds, j.base[ds.key])
		} else {
			c, e = d.syncIndexed(ctx, ds, j.base[ds.key])
		}
		changed = changed || c
		if e != nil {
			errs = append(errs, e)
			if retry, _ := asnRetry(e); retry {
				break
			}
		}
	}
	if len(errs) == 0 {
		return changed, nil
	}
	// The first retryable error decides; if none is, the first.
	for _, e := range errs {
		if retry, _ := asnRetry(e); retry {
			return changed, e
		}
	}
	return changed, errs[0]
}

// get sends a GET. A response other than 200 or 304 is an *asnHTTPError,
// its body drained.
func (d *asnDownloader) get(ctx context.Context, u string, hdr http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", d.ua)
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotModified {
		return resp, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	return nil, &asnHTTPError{url: u, code: resp.StatusCode,
		retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
}

// logEntry is one line of a pfx2as-creation.log.
type logEntry struct {
	seq, time int64
	path      string
}

var asnLogPath = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)

// newestLogEntry returns the newest entry of a creation log -- lines of
// "<seq> <unix time> <path relative to the directory>" after comment lines
// -- by time, the higher sequence number breaking a tie. Lines that do not
// parse, paths that are not plain relative paths, and entries dated more
// than asnMaxFutureSkew after now (a typo would otherwise win forever) are
// skipped.
func newestLogEntry(body []byte, now time.Time) (logEntry, error) {
	var best logEntry
	found := false
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), maxASNLogBytes)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		seq, err1 := strconv.ParseInt(f[0], 10, 64)
		ts, err2 := strconv.ParseInt(f[1], 10, 64)
		p := f[2]
		if err1 != nil || err2 != nil || len(p) > 256 || !asnLogPath.MatchString(p) || path.Clean(p) != p ||
			strings.Contains("/"+p+"/", "/../") || strings.Contains("/"+p+"/", "/./") {
			continue
		}
		if ts > now.Add(asnMaxFutureSkew).Unix() {
			continue
		}
		if !found || ts > best.time || (ts == best.time && seq > best.seq) {
			best, found = logEntry{seq, ts, p}, true
		}
	}
	if err := sc.Err(); err != nil {
		return logEntry{}, err
	}
	if !found {
		return logEntry{}, errors.New("the creation log lists no files")
	}
	return best, nil
}

// syncIndexed brings a prefix-to-AS dataset up to date: it reads the
// directory's creation log (conditionally, when it has fetched it before)
// and downloads the newest file it lists if that is not the one installed.
func (d *asnDownloader) syncIndexed(ctx context.Context, ds asnDataset, base string) (bool, error) {
	d.mu.Lock()
	fs := *d.fileState(ds)
	d.mu.Unlock()
	ok := d.installedOK(ds, &fs)

	logURL := base + "/" + asnCreationLog
	hdr := http.Header{}
	if fs.URL == base && fs.NewestPath != "" {
		if fs.LogETag != "" {
			hdr.Set("If-None-Match", fs.LogETag)
		}
		if fs.LogLastModified != "" {
			hdr.Set("If-Modified-Since", fs.LogLastModified)
		}
	}
	lctx, cancel := context.WithTimeout(ctx, asnLogTimeout)
	defer cancel()
	resp, err := d.get(lctx, logURL, hdr)
	if err != nil {
		return false, err
	}
	var e logEntry
	if resp.StatusCode == http.StatusNotModified {
		_ = resp.Body.Close()
		e = logEntry{fs.NewestSeq, fs.NewestTime, fs.NewestPath}
	} else {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxASNLogBytes+1))
		_ = resp.Body.Close()
		if err != nil {
			return false, fmt.Errorf("GET %s: %w", logURL, err)
		}
		if len(body) > maxASNLogBytes {
			return false, &asnContentError{fmt.Errorf("GET %s: larger than %d bytes", logURL, maxASNLogBytes)}
		}
		e, err = newestLogEntry(body, time.Now())
		if err != nil {
			return false, &asnContentError{fmt.Errorf("GET %s: %w", logURL, err)}
		}
		fs.URL, fs.LogETag, fs.LogLastModified = base, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
		fs.NewestPath, fs.NewestSeq, fs.NewestTime = e.path, e.seq, e.time
		d.saveFileState(ds, fs)
	}

	// From the directory the installed file came from, sequence numbers
	// say what is older; from another (a mirror newly configured), times.
	older := e.time < fs.Generated
	if fs.SourceURL == base && fs.Seq > 0 {
		older = e.seq < fs.Seq
	}
	switch {
	case ok && e.path == fs.Source:
		d.log.Debug(asnDescribePrefixes+" is up to date", "dataset", ds.key, "file", path.Base(e.path))
		return false, nil
	case ok && older:
		d.log.Debug(asnDescribePrefixes+": the server lists an older file than the one installed", "dataset", ds.key,
			"listed", e.path, "installed", fs.Source)
		return false, nil
	case e.path == fs.Rejected:
		// Still a failure: the data is not current.
		return false, &asnContentError{fmt.Errorf("the newest IP%s file, %s, was refused; waiting for a newer one",
			ds.key, e.path)}
	}

	fileURL := base + "/" + e.path
	got, err := d.fetchFile(ctx, fileURL, nil)
	if err != nil {
		return false, err
	}
	defer got.discard()
	n, err := verifyPrefixFile(got.tmp, ds.key)
	if err == nil {
		err = checkCollapse(n, &fs, ok, "prefixes")
	}
	if err != nil && asnDamaged(err) {
		if got.sum != fs.DamagedSHA256 {
			fs.DamagedSHA256 = got.sum
			d.saveFileState(ds, fs)
			return false, fmt.Errorf("%s: damaged in transit: %w", fileURL, err)
		}
		err = fmt.Errorf("the same damaged bytes twice; the file is damaged on the server: %w", err)
	}
	if err != nil {
		fs.Rejected = e.path
		d.saveFileState(ds, fs)
		d.log.Warn(asnDescribePrefixes+" file refused", "url", fileURL, "error", err)
		return false, &asnContentError{fmt.Errorf("%s: %w", fileURL, err)}
	}
	mtime := time.Unix(e.time, 0)
	if lm, err := http.ParseTime(got.header.Get("Last-Modified")); err == nil {
		mtime = lm
	}
	if err := d.install(ds, got, ok, mtime); err != nil {
		return false, err
	}
	fs.Source, fs.SourceURL, fs.Seq, fs.Generated = e.path, base, e.seq, e.time
	fs.ETag, fs.LastModified = got.header.Get("ETag"), got.header.Get("Last-Modified")
	fs.SHA256, fs.Records, fs.Installed, fs.Rejected, fs.DamagedSHA256 = got.sum, n, time.Now(), "", ""
	d.saveFileState(ds, fs)
	d.log.Info(asnDescribePrefixes+" downloaded", "dataset", ds.key, "file", path.Base(e.path),
		"prefixes", n, "bytes", got.size)
	return true, nil
}

// syncLatest brings the organizations dataset up to date: it fetches the
// directory's latest file, conditionally on the copy installed (and on the
// one last refused), and installs it if it differs.
func (d *asnDownloader) syncLatest(ctx context.Context, ds asnDataset, base string) (bool, error) {
	d.mu.Lock()
	fs := *d.fileState(ds)
	d.mu.Unlock()
	ok := d.installedOK(ds, &fs)

	fileURL := base + "/" + ds.latest
	// Conditional on the file refused, if one was, so that a 304 means it
	// is still the one being served; otherwise on the file installed.
	hdr := http.Header{}
	rejected := fs.URL == base && fs.RejectedETag != ""
	switch {
	case rejected:
		hdr.Set("If-None-Match", fs.RejectedETag)
	case fs.URL == base && ok:
		if fs.ETag != "" {
			hdr.Set("If-None-Match", fs.ETag)
		}
		if fs.LastModified != "" {
			hdr.Set("If-Modified-Since", fs.LastModified)
		}
	}
	got, err := d.fetchFile(ctx, fileURL, hdr)
	if err != nil {
		return false, err
	}
	defer got.discard()
	if got.notModified && rejected {
		// Still a failure: the data is not current.
		return false, &asnContentError{fmt.Errorf("%s is still the file refused; waiting for a newer one", fileURL)}
	}
	if got.notModified {
		d.log.Debug(asnDescribeOrgs + " is up to date")
		return false, nil
	}
	etag, lm := got.header.Get("ETag"), got.header.Get("Last-Modified")
	if ok && got.sum == fs.SHA256 {
		fs.URL, fs.ETag, fs.LastModified, fs.RejectedETag = base, etag, lm, ""
		d.saveFileState(ds, fs)
		return false, nil
	}
	n, err := verifyOrgFile(got.tmp)
	if err == nil {
		err = checkCollapse(n, &fs, ok, "AS numbers")
	}
	if err != nil && asnDamaged(err) {
		if got.sum != fs.DamagedSHA256 {
			fs.DamagedSHA256 = got.sum
			d.saveFileState(ds, fs)
			return false, fmt.Errorf("%s: damaged in transit: %w", fileURL, err)
		}
		err = fmt.Errorf("the same damaged bytes twice; the file is damaged on the server: %w", err)
	}
	if err != nil {
		fs.URL, fs.RejectedETag = base, etag
		d.saveFileState(ds, fs)
		d.log.Warn(asnDescribeOrgs+" file refused", "url", fileURL, "error", err)
		return false, &asnContentError{fmt.Errorf("%s: %w", fileURL, err)}
	}
	mtime := time.Now()
	if t, err := http.ParseTime(lm); err == nil {
		mtime = t
	}
	if err := d.install(ds, got, ok, mtime); err != nil {
		return false, err
	}
	fs.URL, fs.Source, fs.SourceURL, fs.Generated = base, ds.latest, base, mtime.Unix()
	fs.ETag, fs.LastModified, fs.RejectedETag = etag, lm, ""
	fs.SHA256, fs.Records, fs.Installed, fs.DamagedSHA256 = got.sum, n, time.Now(), ""
	d.saveFileState(ds, fs)
	d.log.Info(asnDescribeOrgs+" downloaded", "asns", n, "bytes", got.size,
		"data_time", mtime.UTC().Format(time.RFC3339))
	return true, nil
}

func (d *asnDownloader) saveFileState(ds asnDataset, fs asnFileState) {
	d.mu.Lock()
	*d.fileState(ds) = fs
	d.mu.Unlock()
}

// checkCollapse refuses a file with far fewer records than the intact one
// it would replace: a truncated or partial dataset.
func checkCollapse(n int, fs *asnFileState, installedOK bool, what string) error {
	if installedOK && fs.Records > 0 && n*asnCollapseDivisor < fs.Records {
		return fmt.Errorf("%d %s, fewer than 1/%d of the %d in the file it would replace", n, what, asnCollapseDivisor, fs.Records)
	}
	return nil
}

// fetched is a downloaded file, in a temporary file in the download
// directory.
type fetched struct {
	tmp         string
	sum         string
	size        int64
	header      http.Header
	notModified bool
}

func (f *fetched) discard() {
	if f.tmp != "" {
		_ = os.Remove(f.tmp)
	}
}

// fetchFile downloads u into a temporary file, bounded in size and time.
func (d *asnDownloader) fetchFile(ctx context.Context, u string, hdr http.Header) (*fetched, error) {
	ctx, cancel := context.WithTimeout(ctx, asnFileTimeout)
	defer cancel()
	resp, err := d.get(ctx, u, hdr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		return &fetched{notModified: true, header: resp.Header}, nil
	}
	if resp.ContentLength > maxASNFileBytes {
		return nil, &asnContentError{fmt.Errorf("GET %s: %d bytes, more than the %d allowed", u, resp.ContentLength, maxASNFileBytes)}
	}
	f, err := os.CreateTemp(d.store.dir, asnTempPattern)
	if err != nil {
		return nil, fmt.Errorf("creating a temporary file: %w", err)
	}
	out := &fetched{tmp: f.Name(), header: resp.Header}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxASNFileBytes+1))
	if err == nil && n > maxASNFileBytes {
		err = &asnContentError{fmt.Errorf("larger than the %d bytes allowed", maxASNFileBytes)}
	}
	if err == nil && resp.ContentLength >= 0 && n != resp.ContentLength {
		err = fmt.Errorf("received %d of %d bytes", n, resp.ContentLength)
	}
	if err != nil {
		_ = f.Close()
		out.discard()
		return nil, fmt.Errorf("GET %s: %w", u, err)
	}
	if err := finishTemp(f); err != nil {
		out.discard()
		return nil, err
	}
	out.sum, out.size = hex.EncodeToString(h.Sum(nil)), n
	return out, nil
}

// install puts a verified download in place. When the current file is the
// intact one the state file describes, it is kept as the previous file
// first; otherwise the previous file is left as it is, as the last one known
// good. Each step is a rename, so the current file is never missing or
// partly written.
func (d *asnDownloader) install(ds asnDataset, got *fetched, keepPrev bool, mtime time.Time) error {
	cur, prev := d.store.current(ds), d.store.prev(ds)
	if err := os.Chtimes(got.tmp, mtime, mtime); err != nil {
		return err
	}
	if keepPrev {
		ptmp := filepath.Join(d.store.dir, ".download-prev-"+ds.key+".tmp") // asnTempPattern
		_ = os.Remove(ptmp)
		if err := os.Link(cur, ptmp); err != nil {
			if err := copyASNFile(cur, ptmp); err != nil {
				return fmt.Errorf("keeping the previous file: %w", err)
			}
		}
		if err := os.Rename(ptmp, prev); err != nil {
			_ = os.Remove(ptmp)
			return fmt.Errorf("keeping the previous file: %w", err)
		}
	}
	if err := os.Rename(got.tmp, cur); err != nil {
		return err
	}
	got.tmp = ""
	return syncDir(d.store.dir)
}

func copyASNFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := finishTemp(out); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Chtimes(dst, fi.ModTime(), fi.ModTime())
}

// errTooLarge is a file that decompresses to more than maxASNExpandedBytes.
var errTooLarge = fmt.Errorf("decompresses to more than %d bytes", maxASNExpandedBytes)

// boundedReader fails a read past its limit.
type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		var one [1]byte
		for {
			n, err := b.r.Read(one[:])
			if n > 0 {
				return 0, errTooLarge
			}
			if err != nil {
				return 0, err
			}
		}
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

// maybeGunzip returns r decompressed if it starts as a gzip stream does,
// and r otherwise; the whole stream must be intact (every member's CRC and
// length are checked at its end). done releases the decompressor.
func maybeGunzip(name string, r io.Reader) (out io.Reader, done func(), err error) {
	br := bufio.NewReaderSize(r, 64<<10)
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, err)
		}
		return zr, func() { _ = zr.Close() }, nil
	}
	return br, func() {}, nil
}

// openVerify opens a downloaded file decompressed, bounded in size.
func openVerify(p string) (io.Reader, func(), error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, nil, err
	}
	r, done, err := maybeGunzip(p, f)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	closeAll := func() { done(); _ = f.Close() }
	// The parsers decompress a stream that starts as gzip does, with no
	// bound of their own: a gzip inside the gzip would escape this one.
	br := bufio.NewReaderSize(&boundedReader{r: r, left: maxASNExpandedBytes}, 64<<10)
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		closeAll()
		return nil, nil, errNestedGzip
	}
	return br, closeAll, nil
}

// errNestedGzip is a gzip stream whose contents are another.
var errNestedGzip = errors.New("a gzip stream inside a gzip stream")

// verifyPrefixFile checks a downloaded prefix-to-AS file: it decompresses
// in full, parses, and has prefixes of its family. It returns how many.
func verifyPrefixFile(p, family string) (int, error) {
	r, done, err := openVerify(p)
	if err != nil {
		return 0, err
	}
	defer done()
	t, err := ParseASNTable([]string{"download"}, []io.Reader{r})
	if err != nil {
		return 0, err
	}
	i := t.Info()
	n := i.PrefixesV4
	if family == asnSetV6.key {
		n = i.PrefixesV6
	}
	if n == 0 {
		return 0, fmt.Errorf("no IP%s prefixes in the file", family)
	}
	return n, nil
}

// verifyOrgFile checks a downloaded AS organizations file: it
// decompresses in full and parses. It returns how many AS numbers it names.
func verifyOrgFile(p string) (int, error) {
	r, done, err := openVerify(p)
	if err != nil {
		return 0, err
	}
	defer done()
	t, err := ParseASNOrgTable("download", r)
	if err != nil {
		return 0, err
	}
	return t.Info().ASNs, nil
}

// asnDownloadStatus is what the collector ad publishes.
type asnDownloadStatus struct {
	jobs  map[string]asnJobStatus
	files map[string]asnFileStatus
}

type asnJobStatus struct {
	lastAttempt, lastSuccess, next time.Time
	failures                       int
}

type asnFileStatus struct {
	source    string
	generated time.Time
}

func (d *asnDownloader) status() asnDownloadStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := asnDownloadStatus{jobs: map[string]asnJobStatus{}, files: map[string]asnFileStatus{}}
	for _, j := range d.jobs {
		js := d.jobState(j)
		s.jobs[j.name] = asnJobStatus{lastAttempt: js.LastAttempt, lastSuccess: js.LastSuccess, next: j.next, failures: j.fails}
		for _, ds := range j.sets {
			fs := d.fileState(ds)
			if fs.Source == "" {
				continue
			}
			fst := asnFileStatus{source: path.Base(fs.Source)}
			if fs.Generated > 0 {
				fst.generated = time.Unix(fs.Generated, 0)
			}
			s.files[ds.key] = fst
		}
	}
	return s
}

// asnReloader runs reloads after downloads, outside the downloader, so
// that stopping a downloader never waits on a reload that waits on the
// lock its stopper holds.
type asnReloader struct {
	ch chan struct{}
}

func newASNReloader() *asnReloader { return &asnReloader{ch: make(chan struct{}, 1)} }

func (r *asnReloader) notify() {
	select {
	case r.ch <- struct{}{}:
	default:
	}
}

func (r *asnReloader) run(ctx context.Context, reload func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.ch:
			reload()
		}
	}
}
