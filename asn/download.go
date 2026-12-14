package asn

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

// Config says which of the data ASN lookups use a Downloader fetches and
// keeps current: the RouteViews prefix-to-AS files (CAIDA's
// routeviews-prefix2as and routeviews6-prefix2as datasets), and CAIDA's AS
// Organizations dataset, which names the holders of AS numbers.
//
// The files are kept in Dir, with the previous good copy of each, and with
// what is known about them in a state file, so a restarted process loads
// them at once and does not fetch again while they are fresh. A process
// that cannot reach the server keeps working on what it has, or without the
// data. Config is comparable: a changed Config is a reason to restart the
// downloads.
type Config struct {
	// Prefixes downloads the prefix-to-AS files.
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
	// file. 0 means DefaultPrefixInterval and DefaultOrgInterval;
	// less than MinInterval is refused.
	Interval, OrgInterval time.Duration
}

// The defaults for Config.
const (
	DefaultPrefixURLV4    = "https://publicdata.caida.org/datasets/routing/routeviews-prefix2as"
	DefaultPrefixURLV6    = "https://publicdata.caida.org/datasets/routing/routeviews6-prefix2as"
	DefaultOrgURL         = "https://publicdata.caida.org/datasets/as-organizations"
	DefaultPrefixInterval = 24 * time.Hour
	DefaultOrgInterval    = 7 * 24 * time.Hour
	MinInterval           = time.Hour
)

// Active reports whether anything is downloaded.
func (d Config) Active() bool { return d.Prefixes || d.Orgs }

// WithDefaults fills in the defaults.
func (d Config) WithDefaults() Config {
	if d.URLV4 == "" {
		d.URLV4 = DefaultPrefixURLV4
	}
	if d.URLV6 == "" {
		d.URLV6 = DefaultPrefixURLV6
	}
	if d.OrgURL == "" {
		d.OrgURL = DefaultOrgURL
	}
	if d.Interval == 0 {
		d.Interval = DefaultPrefixInterval
	}
	if d.OrgInterval == 0 {
		d.OrgInterval = DefaultOrgInterval
	}
	d.URLV4 = strings.TrimRight(d.URLV4, "/")
	d.URLV6 = strings.TrimRight(d.URLV6, "/")
	d.OrgURL = strings.TrimRight(d.OrgURL, "/")
	return d
}

// Validate checks d: an absolute Dir when anything is downloaded,
// intervals of at least MinInterval, and http or https directory URLs.
func (d Config) Validate() error {
	if !d.Active() {
		return nil
	}
	if !filepath.IsAbs(d.Dir) {
		return fmt.Errorf("asn: downloading the ASN data needs an absolute directory to keep it in, not %q", d.Dir)
	}
	for _, iv := range []time.Duration{d.Interval, d.OrgInterval} {
		if iv != 0 && iv < MinInterval {
			return fmt.Errorf("asn: an ASN download interval of %s is under the minimum of %s", iv, MinInterval)
		}
	}
	for _, u := range []string{d.URLV4, d.URLV6, d.OrgURL} {
		if u == "" {
			continue
		}
		if err := CheckURL(u); err != nil {
			return err
		}
	}
	return nil
}

// CheckURL refuses a dataset directory URL that is not http or https, or
// that carries credentials, a query or a fragment.
func CheckURL(u string) error {
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || p.User != nil ||
		p.RawQuery != "" || p.Fragment != "" {
		return fmt.Errorf("asn: ASN download URL %q: want an http or https URL of a directory, with no credentials or query", u)
	}
	return nil
}

// Describe says what d downloads, from where, how often, and into which
// directory, for a log line.
func (d Config) Describe() string {
	d = d.WithDefaults()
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
	asnSetV4  = asnDataset{key: DatasetV4, file: "pfx2as-v4.gz"}
	asnSetV6  = asnDataset{key: DatasetV6, file: "pfx2as-v6.gz"}
	asnSetOrg = asnDataset{key: DatasetOrg, file: "as2org.gz", latest: LatestOrgFile}
)

const (
	asnCreationLog = CreationLog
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

	// Prev is the file kept as the previous copy, when it was the intact
	// file installed before.
	Prev *asnPrevState `json:"prev,omitempty"`
}

// asnPrevState describes the previous copy of a dataset's file.
type asnPrevState struct {
	Source    string `json:"source,omitempty"`
	Seq       int64  `json:"seq,omitempty"`
	Generated int64  `json:"generated,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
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
	asnCollapseDivisor   = 2 // a file with fewer than 1/2 the records of the one it replaces is refused
	asnDescribePrefixes  = "prefix-to-AS data"
	asnDescribeOrgs      = "AS organization data"
	defaultProduct       = "golang-ccb-asn"
	defaultProductURL    = "https://github.com/bbockelm/golang-ccb"
	defaultProductModule = "github.com/bbockelm/golang-ccb"
)

// The jobs a Downloader runs, as Recheck and Status name them.
const (
	// JobPrefixes downloads the IPv4 and IPv6 prefix-to-AS files.
	JobPrefixes = "prefixes"
	// JobOrgs downloads the AS organizations file.
	JobOrgs = "orgs"
)

// The files of CAIDA's dataset directories a Downloader reads.
const (
	// CreationLog lists a prefix-to-AS directory's files.
	CreationLog = "pfx2as-creation.log"
	// LatestOrgFile is the newest file of the AS Organizations directory.
	LatestOrgFile = "latest.as-org2info.txt.gz"
)

// The datasets a Downloader keeps, as Status and Installed name them.
const (
	DatasetV4  = "v4"
	DatasetV6  = "v6"
	DatasetOrg = "org"
)

// userAgent names the software and nothing else: no site, host or user. It
// is "<product>/<version> (+<url>)", the version being that of module in
// the running binary's build information (the main module's when module
// is ""); the version is left out when unknown, and the URL when "".
func userAgent(product, url, module string) string {
	v := ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		if module == "" || bi.Main.Path == module {
			v = bi.Main.Version
		}
		for _, d := range bi.Deps {
			if module != "" && d.Path == module {
				v = d.Version
			}
		}
	}
	ua := product
	if v != "" && v != "(devel)" {
		ua += "/" + v
	}
	if url != "" {
		ua += " (+" + url + ")"
	}
	return ua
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

// HTTPError is a response other than 200 or 304. Sync and the log report
// it; errors.As finds it in what Sync returns.
type HTTPError struct {
	URL        string
	StatusCode int
	// RetryAfter is the server's Retry-After, capped at a week; 0 if none.
	RetryAfter time.Duration
}

func (e *HTTPError) Error() string {
	s := strings.TrimSpace(fmt.Sprintf("GET %s: %d %s", e.URL, e.StatusCode, http.StatusText(e.StatusCode)))
	if e.RetryAfter > 0 {
		s += fmt.Sprintf(" (retry after %s)", e.RetryAfter)
	}
	return s
}

// ContentError is a file the server sent that was refused: it did not
// verify, or it is the file refused before. Fetching it again would fetch
// the same file, so the next attempt waits for the next scheduled check.
type ContentError struct{ Err error }

func (e *ContentError) Error() string { return e.Err.Error() }
func (e *ContentError) Unwrap() error { return e.Err }

// asnRetry says how to follow a failed attempt: retry with backoff (and
// no sooner than after), or wait for the next scheduled check.
func asnRetry(err error) (retry bool, after time.Duration) {
	var he *HTTPError
	if errors.As(err, &he) {
		switch {
		case he.StatusCode == http.StatusRequestTimeout, he.StatusCode == http.StatusTooManyRequests, he.StatusCode >= 500:
			return true, he.RetryAfter
		}
		return false, he.RetryAfter
	}
	var ce *ContentError
	if errors.As(err, &ce) {
		return false, 0
	}
	var de *DirError
	if errors.As(err, &de) {
		return false, 0
	}
	// The network, damage in transit, or the local disk.
	return true, 0
}

// DirError is a download directory the downloader will not write in: not a
// directory, or one others can write. It stands until an administrator
// fixes it, so the next attempt waits for the next scheduled check.
type DirError struct{ Err error }

func (e *DirError) Error() string { return "download directory: " + e.Err.Error() }
func (e *DirError) Unwrap() error { return e.Err }

// Outcomes of a Sync that are not failures and installed nothing, for
// errors.Is.
var (
	// ErrDirBusy: another process holds the download directory's lock and
	// is downloading into it.
	ErrDirBusy = errors.New("another process is downloading into the directory")
	// ErrCheckedElsewhere: another process sharing the directory checked
	// within half an interval; the files on disk are what it installed.
	ErrCheckedElsewhere = errors.New("another process sharing the directory checked it recently")
	// ErrNotDue: the job's files are fresh, or it is waiting out a backoff
	// or a server's Retry-After, so it was not checked (see NotDueError).
	ErrNotDue = errors.New("not due")
)

// NotDueError is a job Sync did not check, and when it may be checked.
type NotDueError struct {
	Job   string
	Until time.Time
}

func (e *NotDueError) Error() string {
	return fmt.Sprintf("%s: not due until %s", e.Job, e.Until.UTC().Format(time.RFC3339))
}

// Is makes errors.Is(err, ErrNotDue) true.
func (e *NotDueError) Is(target error) bool { return target == ErrNotDue }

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
	// phase is this process's time of day (of week, for the weekly check)
	// for its scheduled checks, chosen at random when the downloader
	// starts, so that processes do not all check at once.
	phase time.Duration
	next  time.Time
	// earliest is when Sync may next check j: next, less the few minutes
	// a starting process waits before its first attempt.
	earliest time.Time
	// lastWarn is when a failure was last logged at warning level.
	lastWarn time.Time
	// fails counts consecutive failed attempts since the last success.
	fails int
}

// Options are what a Downloader needs beyond its Config. The zero value
// is usable.
type Options struct {
	// Product names the program in the User-Agent of every request,
	// "<Product>/<version> (+<ProductURL>)": the version is that of
	// ProductModule in the running binary's build information (the main
	// module's when ""), and the URL, a page about the program, is left out
	// when "". With Product "", the User-Agent names this package. Nothing
	// else is sent: no site, host or user.
	Product, ProductURL, ProductModule string
	// Logger receives the downloader's log lines; nil means slog.Default().
	Logger *slog.Logger
	// Client sends the requests; nil means a client that honours the
	// proxy environment (HTTPS_PROXY, HTTP_PROXY, NO_PROXY), bounds the
	// wait for a response's headers to a minute, and refuses a redirect
	// from https to anything else. A client given here is copied, and the
	// copy still refuses that redirect (and stops after five) before
	// applying the client's own CheckRedirect; bounding the wait for
	// headers is up to its Transport.
	Client *http.Client
	// Now is the clock; nil means time.Now. The schedule's timers run on
	// the time package's clock, so a test that replaces Now runs in a
	// testing/synctest bubble.
	Now func() time.Time
	// RandN returns a uniform value in [0, n): the schedule's random
	// phase, jitter and backoff. nil means one from crypto/rand.
	RandN func(n int64) int64
	// OnInstall, if set, is called after the downloader installs a file,
	// or finds that another process sharing the directory did (or is
	// downloading into it): the files should be loaded again. It runs on
	// the goroutine of the attempt -- Start's, or the caller's of Sync --
	// with no lock held, so it may call Status and Recheck; the next
	// attempt waits for it to return.
	OnInstall func()
}

// Downloader keeps the files of a Config current, running its schedules
// one attempt at a time. Create one with NewDownloader; it does nothing
// until Start.
type Downloader struct {
	cfg     Config
	store   asnStore
	client  *http.Client
	ua      string
	log     *slog.Logger
	randN   func(int64) int64
	now     func() time.Time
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

// NewDownloader returns a downloader for cfg, which should have passed
// Validate. It reads the state file in cfg.Dir, if there is one, and
// schedules each job's first attempt: a few minutes after Start, or, for
// files on disk that are intact and were checked within the interval, at
// the process's next scheduled check.
func NewDownloader(cfg Config, opts Options) *Downloader {
	cfg = cfg.WithDefaults()
	product, url, module := opts.Product, opts.ProductURL, opts.ProductModule
	if product == "" {
		product, url, module = defaultProduct, defaultProductURL, defaultProductModule
	}
	d := &Downloader{
		cfg:     cfg,
		store:   asnStore{dir: cfg.Dir},
		client:  opts.Client,
		ua:      userAgent(product, url, module),
		log:     opts.Logger,
		randN:   opts.RandN,
		now:     opts.Now,
		updated: opts.OnInstall,
		wake:    make(chan struct{}, 1),
	}
	if d.client == nil {
		d.client = newASNHTTPClient()
	} else {
		c := *d.client
		own := c.CheckRedirect
		c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if err := checkASNRedirect(req, via); err != nil {
				return err
			}
			if own != nil {
				return own(req, via)
			}
			return nil
		}
		d.client = &c
	}
	if d.log == nil {
		d.log = slog.Default()
	}
	if d.randN == nil {
		d.randN = cryptoRandN
	}
	if d.now == nil {
		d.now = time.Now
	}
	log := d.log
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
		d.jobs = append(d.jobs, &asnJob{name: JobPrefixes, what: asnDescribePrefixes,
			sets: []asnDataset{asnSetV4, asnSetV6}, base: map[string]string{"v4": cfg.URLV4, "v6": cfg.URLV6},
			interval: cfg.Interval})
	}
	if cfg.Orgs {
		d.jobs = append(d.jobs, &asnJob{name: JobOrgs, what: asnDescribeOrgs,
			sets: []asnDataset{asnSetOrg}, base: map[string]string{"org": cfg.OrgURL},
			interval: cfg.OrgInterval})
	}
	now := d.now()
	for _, j := range d.jobs {
		j.phase = time.Duration(d.randN(int64(j.interval)))
		j.fails = d.jobState(j).Failures
		j.next, j.earliest = d.firstAttempt(j, now)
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

func (d *Downloader) jobState(j *asnJob) *asnJobState {
	js := d.st.Jobs[j.name]
	if js == nil {
		js = &asnJobState{}
		d.st.Jobs[j.name] = js
	}
	return js
}

func (d *Downloader) fileState(ds asnDataset) *asnFileState {
	fs := d.st.Files[ds.key]
	if fs == nil {
		fs = &asnFileState{}
		d.st.Files[ds.key] = fs
	}
	return fs
}

// installedOK reports whether ds's current file is the one the state file
// describes.
func (d *Downloader) installedOK(ds asnDataset, fs *asnFileState) bool {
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

// slot is this process's first scheduled time for j at or after t, plus a
// jitter of up to an hour (a twenty-fourth of the interval, if less).
func (d *Downloader) slot(j *asnJob, t time.Time) time.Time {
	s := t.Truncate(j.interval).Add(j.phase)
	for s.Before(t) {
		s = s.Add(j.interval)
	}
	return s.Add(time.Duration(d.randN(int64(min(j.interval/24, asnSlotJitterMax)))))
}

// backoff is the wait before retry n (1 for the first): exponential with
// full jitter, from asnRetryBase doubling to asnRetryCap, and never under
// asnRetryMin.
func (d *Downloader) backoff(n int) time.Duration {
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
// next scheduled check; otherwise the first attempt is a few
// minutes after startup, and no sooner than a backoff after the last failed
// attempt, so that a process restarting in a loop does not fetch in a loop.
//
// earliest is the same without the startup wait: when Sync may check j.
func (d *Downloader) firstAttempt(j *asnJob, now time.Time) (next, earliest time.Time) {
	js := d.jobState(j)
	fresh := !js.LastSuccess.IsZero() && !js.LastSuccess.After(now) && now.Sub(js.LastSuccess) < j.interval
	for _, ds := range j.sets {
		fresh = fresh && d.installedOK(ds, d.fileState(ds))
	}
	if fresh {
		next = d.slot(j, maxTime(now, js.LastSuccess.Add(j.interval/2)))
		earliest = next
	} else {
		next = now.Add(asnStartupMin + time.Duration(d.randN(int64(asnStartupSpread))))
		if js.Failures > 0 && !js.LastAttempt.IsZero() && !js.LastAttempt.After(now) {
			earliest = js.LastAttempt.Add(d.backoff(js.Failures))
			next = maxTime(next, earliest)
		}
	}
	// A wait the last attempt was told to keep (a Retry-After, or the
	// next scheduled check) outlives a restart. One implausibly far off --
	// a clock that was wrong when it was written -- is ignored.
	if nb := js.NotBefore; nb.Sub(now) <= 2*j.interval {
		earliest = maxTime(earliest, nb)
		next = maxTime(next, nb)
	}
	return next, earliest
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Start runs the schedules in a goroutine until ctx ends or the returned
// stop is called; stop waits for an attempt in flight to end. A Downloader
// is started at most once.
func (d *Downloader) Start(ctx context.Context) (stop func()) {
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

func (d *Downloader) run(ctx context.Context) {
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
		t := time.NewTimer(j.next.Sub(d.now()))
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

// Recheck brings job's (JobPrefixes or JobOrgs) next attempt forward to a
// few minutes from now, unless it is backing off: for when the files it
// installed no longer load.
func (d *Downloader) Recheck(job string) {
	d.mu.Lock()
	for _, j := range d.jobs {
		if j.name != job || j.fails > 0 {
			continue
		}
		now := d.now()
		soon := now.Add(asnStartupMin + time.Duration(d.randN(int64(asnStartupSpread))))
		if soon.Before(j.next) {
			j.next = soon
		}
		if now.Before(j.earliest) {
			j.earliest = now
		}
	}
	d.mu.Unlock()
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// SyncOptions change what Sync does.
type SyncOptions struct {
	// Force checks every job now, even one whose files are fresh or that is
	// waiting out a backoff or a server's Retry-After. Use it sparingly: it
	// is what the schedule exists to avoid.
	Force bool
}

// Sync runs one attempt of each job that is due, in turn, as its schedule
// would; each job's next attempt is scheduled from its outcome. A job is
// not due while its files are fresh (checked within the interval, and
// intact), or while it waits out a backoff after failures or a server's
// Retry-After, all of which outlive a restart: so a process that restarts
// in a loop, or runs Sync from cron, sends no more requests than one that
// keeps running. Use it before Start, or without Start (to fetch the data
// once); not while Start's schedule runs.
//
// It returns nil when every job was checked and its files are current
// (downloaded now, or already up to date). Otherwise it returns each other
// job's outcome, joined: ErrNotDue (a *NotDueError says until when),
// ErrDirBusy, ErrCheckedElsewhere, or why the attempt failed (an
// *HTTPError, a *ContentError, a *DirError, or a network or disk error).
func (d *Downloader) Sync(ctx context.Context, opts SyncOptions) error {
	var errs []error
	for _, j := range d.jobs {
		d.mu.Lock()
		earliest := j.earliest
		d.mu.Unlock()
		if !opts.Force && d.now().Before(earliest) {
			errs = append(errs, &NotDueError{Job: j.name, Until: earliest})
			continue
		}
		if err := d.try(ctx, j); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", j.what, err))
		}
	}
	return errors.Join(errs...)
}

// removeTemps clears temporary files an interrupted attempt left. The
// caller holds the directory's lock: only its holder writes temporary
// files, so any there are left over.
func (d *Downloader) removeTemps() {
	m, _ := filepath.Glob(filepath.Join(d.store.dir, asnTempPattern))
	for _, p := range m {
		_ = os.Remove(p)
	}
}

// attempt checks j's datasets for newer files and installs them, then
// schedules j's next attempt. It holds the directory's lock throughout; if
// another process holds it, or checked within half an interval, it skips
// the check and loads what that process downloaded.
func (d *Downloader) attempt(ctx context.Context, j *asnJob) { _ = d.try(ctx, j) }

// try is attempt, returning the attempt's error.
func (d *Downloader) try(ctx context.Context, j *asnJob) error {
	if err := d.prepareDir(); err != nil {
		d.finish(j, err)
		return err
	}
	lock, err := lockASNDir(d.store.dir)
	if errors.Is(err, ErrDirBusy) {
		d.skipBusy(j)
		return ErrDirBusy
	}
	if err != nil {
		err = &DirError{err}
		d.finish(j, err)
		return err
	}
	defer func() { _ = lock.Close() }()
	d.removeTemps()
	if d.checkedElsewhere(j) {
		return ErrCheckedElsewhere
	}

	// The attempt counts as failed until it finishes, on disk: a process
	// that dies part-way (out of memory verifying a file, say) restarts
	// into the backoff, not into another fetch a few minutes later.
	now := d.now()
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
		return err
	}
	d.finish(j, err)
	return err
}

// finish records an attempt's outcome and schedules the next.
func (d *Downloader) finish(j *asnJob, err error) {
	now := d.now()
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
			d.log.Warn(j.what+" download failed; going on with the data on hand", attrs...)
		} else {
			d.log.Debug(j.what+" download failed", attrs...)
		}
	}
	js.Failures = j.fails
	j.earliest = j.next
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
func (d *Downloader) prepareDir() error {
	dir := d.store.dir
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("creating the download directory: %w", err)
	}
	if err := checkASNDir(dir); err != nil {
		return &DirError{err}
	}
	return nil
}

// skipBusy is an attempt that found another process downloading into the
// directory: it loads what that process installs, and checks again at its
// next scheduled time. It is not a failure.
func (d *Downloader) skipBusy(j *asnJob) {
	d.mu.Lock()
	logged := d.busyLogged
	d.busyLogged = true
	j.next = d.slot(j, d.now().Add(j.interval/2))
	j.earliest = j.next
	d.mu.Unlock()
	msg := "another process is downloading the ASN data into this directory; this process loads what it downloads"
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
func (d *Downloader) checkedElsewhere(j *asnJob) bool {
	disk, err := d.store.readState()
	if err != nil {
		return false
	}
	now := d.now()
	d.mu.Lock()
	mine := d.jobState(j).LastSuccess
	elsewhere := false
	if disk.Jobs != nil {
		if theirs := disk.Jobs[j.name]; theirs != nil && theirs.LastSuccess.After(mine) &&
			!theirs.LastSuccess.After(now) && now.Sub(theirs.LastSuccess) < j.interval/2 {
			elsewhere = true
			j.fails = 0
			j.next = d.slot(j, theirs.LastSuccess.Add(j.interval/2))
			j.earliest = j.next
		}
	}
	changed := d.adoptLocked(disk)
	d.mu.Unlock()
	// Outside the lock: the callback may call Status or Recheck.
	if (elsewhere || changed) && d.updated != nil {
		d.updated()
	}
	return elsewhere
}

// adoptLocked takes the state file's record of the files, which is what is
// on disk, keeping this process's own job records where the file has none.
// It reports whether that names a file other than the one this process
// last knew: another process installed it, and it should be loaded.
func (d *Downloader) adoptLocked(disk asnState) (changed bool) {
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

func (d *Downloader) cloneStateLocked() asnState {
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
func (d *Downloader) sync(ctx context.Context, j *asnJob) (changed bool, err error) {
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

// get sends a GET. A response other than 200 or 304 is an *HTTPError,
// its body drained.
func (d *Downloader) get(ctx context.Context, u string, hdr http.Header) (*http.Response, error) {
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
	return nil, &HTTPError{URL: u, StatusCode: resp.StatusCode,
		RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), d.now())}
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
func (d *Downloader) syncIndexed(ctx context.Context, ds asnDataset, base string) (bool, error) {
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
			return false, &ContentError{fmt.Errorf("GET %s: larger than %d bytes", logURL, maxASNLogBytes)}
		}
		e, err = newestLogEntry(body, d.now())
		if err != nil {
			return false, &ContentError{fmt.Errorf("GET %s: %w", logURL, err)}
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
		return false, &ContentError{fmt.Errorf("the newest IP%s file, %s, was refused; waiting for a newer one",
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
		return false, &ContentError{fmt.Errorf("%s: %w", fileURL, err)}
	}
	mtime := time.Unix(e.time, 0)
	if lm, err := http.ParseTime(got.header.Get("Last-Modified")); err == nil {
		mtime = lm
	}
	if err := d.install(ds, got, ok, mtime); err != nil {
		return false, err
	}
	if ok {
		fs.Prev = &asnPrevState{Source: fs.Source, Seq: fs.Seq, Generated: fs.Generated, SHA256: fs.SHA256}
	}
	fs.Source, fs.SourceURL, fs.Seq, fs.Generated = e.path, base, e.seq, e.time
	fs.ETag, fs.LastModified = got.header.Get("ETag"), got.header.Get("Last-Modified")
	fs.SHA256, fs.Records, fs.Installed, fs.Rejected, fs.DamagedSHA256 = got.sum, n, d.now(), "", ""
	d.saveFileState(ds, fs)
	d.log.Info(asnDescribePrefixes+" downloaded", "dataset", ds.key, "file", path.Base(e.path),
		"prefixes", n, "bytes", got.size)
	return true, nil
}

// syncLatest brings the organizations dataset up to date: it fetches the
// directory's latest file, conditionally on the copy installed (and on the
// one last refused), and installs it if it differs.
func (d *Downloader) syncLatest(ctx context.Context, ds asnDataset, base string) (bool, error) {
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
		return false, &ContentError{fmt.Errorf("%s is still the file refused; waiting for a newer one", fileURL)}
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
		return false, &ContentError{fmt.Errorf("%s: %w", fileURL, err)}
	}
	mtime := d.now()
	if t, err := http.ParseTime(lm); err == nil {
		mtime = t
	}
	if err := d.install(ds, got, ok, mtime); err != nil {
		return false, err
	}
	if ok {
		fs.Prev = &asnPrevState{Source: fs.Source, Seq: fs.Seq, Generated: fs.Generated, SHA256: fs.SHA256}
	}
	fs.URL, fs.Source, fs.SourceURL, fs.Generated = base, ds.latest, base, mtime.Unix()
	fs.ETag, fs.LastModified, fs.RejectedETag = etag, lm, ""
	fs.SHA256, fs.Records, fs.Installed, fs.DamagedSHA256 = got.sum, n, d.now(), ""
	d.saveFileState(ds, fs)
	d.log.Info(asnDescribeOrgs+" downloaded", "asns", n, "bytes", got.size,
		"data_time", mtime.UTC().Format(time.RFC3339))
	return true, nil
}

func (d *Downloader) saveFileState(ds asnDataset, fs asnFileState) {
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
func (d *Downloader) fetchFile(ctx context.Context, u string, hdr http.Header) (*fetched, error) {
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
		return nil, &ContentError{fmt.Errorf("GET %s: %d bytes, more than the %d allowed", u, resp.ContentLength, maxASNFileBytes)}
	}
	f, err := os.CreateTemp(d.store.dir, asnTempPattern)
	if err != nil {
		return nil, fmt.Errorf("creating a temporary file: %w", err)
	}
	out := &fetched{tmp: f.Name(), header: resp.Header}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxASNFileBytes+1))
	if err == nil && n > maxASNFileBytes {
		err = &ContentError{fmt.Errorf("larger than the %d bytes allowed", maxASNFileBytes)}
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
func (d *Downloader) install(ds asnDataset, got *fetched, keepPrev bool, mtime time.Time) error {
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
	t, err := ParseTable([]string{"download"}, []io.Reader{r})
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
	t, err := ParseOrgTable("download", r)
	if err != nil {
		return 0, err
	}
	return t.Info().ASNs, nil
}

// Status is what a Downloader has done and will do.
type Status struct {
	// Dir is the download directory.
	Dir string
	// Jobs are the schedules, by job name (JobPrefixes, JobOrgs).
	Jobs map[string]JobStatus
	// Files are the files installed, by dataset (DatasetV4, DatasetV6,
	// DatasetOrg); a dataset with none installed is left out.
	Files map[string]FileStatus
}

// JobStatus is one schedule's record.
type JobStatus struct {
	LastAttempt, LastSuccess, Next time.Time
	// Failures counts the consecutive failed attempts.
	Failures int
}

// FileStatus describes an installed file.
type FileStatus struct {
	// Source is the name of the file on the server, without its directory.
	Source string
	// Generated is when the data was made: the creation log's time for a
	// prefix-to-AS file, the server's Last-Modified for the organizations
	// file. Zero if not known.
	Generated time.Time
	// Seq is a prefix-to-AS file's sequence number in its creation log.
	Seq int64
	// SHA256 is the installed file's SHA-256, in hex.
	SHA256 string
	// Previous describes the file kept as the previous copy, when it is
	// the one installed before this one; nil if not known.
	Previous *FileStatus
}

// Status reports the schedules and the files installed.
func (d *Downloader) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := Status{Dir: d.store.dir, Jobs: map[string]JobStatus{}, Files: map[string]FileStatus{}}
	for _, j := range d.jobs {
		js := d.jobState(j)
		s.Jobs[j.name] = JobStatus{LastAttempt: js.LastAttempt, LastSuccess: js.LastSuccess, Next: j.next, Failures: j.fails}
		for _, ds := range j.sets {
			if fs := d.fileState(ds); fs.Source != "" {
				s.Files[ds.key] = fs.status()
			}
		}
	}
	return s
}

func (fs *asnFileState) status() FileStatus {
	f := fileStatus(fs.Source, fs.Seq, fs.Generated, fs.SHA256)
	if p := fs.Prev; p != nil && p.SHA256 != "" {
		prev := fileStatus(p.Source, p.Seq, p.Generated, p.SHA256)
		f.Previous = &prev
	}
	return f
}

func fileStatus(source string, seq, generated int64, sum string) FileStatus {
	f := FileStatus{Source: path.Base(source), Seq: seq, SHA256: sum}
	if generated > 0 {
		f.Generated = time.Unix(generated, 0)
	}
	return f
}

// Installed reads the state file a Downloader keeps in dir and returns
// what it says of the files installed there, by dataset. A file that was
// replaced since (by hand, say) is still described: compare its SHA256
// with the file's (File.SHA256 of a table loaded from it) to tell. A
// directory with no state file has nothing installed.
func Installed(dir string) (map[string]FileStatus, error) {
	st, err := asnStore{dir: dir}.readState()
	if err != nil {
		return nil, err
	}
	out := map[string]FileStatus{}
	for k, fs := range st.Files {
		if fs != nil && fs.Source != "" {
			out[k] = fs.status()
		}
	}
	return out, nil
}

// PrefixFiles returns the prefix-to-AS files in a download directory to
// load: the current IPv4 and IPv6 files, or for either one with no current
// file its previous one. fallback is the same with the previous file in
// place of every current one that has one, or nil if none has: what to
// load when the current files do not.
func PrefixFiles(dir string) (primary, fallback []string) {
	return asnStore{dir: dir}.loadPaths(asnSetV4, asnSetV6)
}

// OrgFiles returns the AS organizations file in a download directory to
// load, as PrefixFiles does.
func OrgFiles(dir string) (primary, fallback []string) {
	return asnStore{dir: dir}.loadPaths(asnSetOrg)
}
