package ccbserver

import (
	"context"
	"io"
	"net/http"

	"github.com/bbockelm/golang-ccb/asn"
)

// The ASN data the broker classifies sources by, and names their holders
// with, comes from package asn. The names below keep the ones this package
// has always exported.

// ASNTable maps addresses to the autonomous systems that originate them.
// See asn.Table.
type ASNTable = asn.Table

// ASNTableInfo describes a loaded ASNTable. See asn.TableInfo.
type ASNTableInfo = asn.TableInfo

// ASNFile is one file an ASNTable was read from. See asn.File.
type ASNFile = asn.File

// ASNLoader loads prefix-to-AS files and reloads them only when they
// change. See asn.Loader.
type ASNLoader = asn.Loader

// ASNOrgTable names the organization that holds each AS number. See
// asn.OrgTable.
type ASNOrgTable = asn.OrgTable

// ASNOrg is an organization that holds an AS number. See asn.Org.
type ASNOrg = asn.Org

// ASNOrgTableInfo describes a loaded ASNOrgTable. See asn.OrgTableInfo.
type ASNOrgTableInfo = asn.OrgTableInfo

// ASNDownload has the Server fetch the data its ASN lookups use, and keep
// it current: the prefix-to-AS files, which classes with ASNs are matched
// against, and the AS organizations file, which log lines that name a
// source's ASNs use to name their holders. With Prefixes on, the table is
// built from the downloaded files and Limits.ASNFiles together. See
// asn.Config.
type ASNDownload = asn.Config

// The defaults for ASNDownload.
const (
	DefaultASNPrefixURLV4    = asn.DefaultPrefixURLV4
	DefaultASNPrefixURLV6    = asn.DefaultPrefixURLV6
	DefaultASNOrgURL         = asn.DefaultOrgURL
	DefaultASNPrefixInterval = asn.DefaultPrefixInterval
	DefaultASNOrgInterval    = asn.DefaultOrgInterval
	MinASNDownloadInterval   = asn.MinInterval
	// ASNDownloadDirName is the directory under SPOOL the daemon keeps
	// the files in when CCB_LIMIT_ASN_DOWNLOAD_DIR is unset.
	ASNDownloadDirName = "htc-ccb-asn"
)

// ErrASNFileEmpty reports a prefix-to-AS file with no prefix in it that
// parsed. See asn.ErrFileEmpty.
var ErrASNFileEmpty = asn.ErrFileEmpty

// ErrASNOrgFileEmpty reports an AS organizations file in which no AS
// record names an organization the file has. See asn.ErrOrgFileEmpty.
var ErrASNOrgFileEmpty = asn.ErrOrgFileEmpty

// ParseASNTable builds a table from prefix-to-AS data. See asn.ParseTable.
func ParseASNTable(names []string, readers []io.Reader) (*ASNTable, error) {
	return asn.ParseTable(names, readers)
}

// LoadASNTable reads prefix-to-AS files. See asn.LoadTable.
func LoadASNTable(paths ...string) (*ASNTable, error) {
	return asn.LoadTable(paths...)
}

// ParseASNOrgTable builds a table from AS organizations data. See
// asn.ParseOrgTable.
func ParseASNOrgTable(name string, r io.Reader) (*ASNOrgTable, error) {
	return asn.ParseOrgTable(name, r)
}

// The User-Agent the broker's downloads send: "htc-ccb/<version>" and the
// project's page.
const (
	asnProduct       = "htc-ccb"
	asnProductURL    = "https://github.com/bbockelm/golang-ccb"
	asnProductModule = "github.com/bbockelm/golang-ccb"
)

// originList renders an origin set for a journal record.
func originList(asns []uint32) []any {
	out := make([]any, len(asns))
	for i, n := range asns {
		out[i] = int64(n)
	}
	return out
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

// asnDownloadHooks replace the downloader's randomness and HTTP client in
// tests.
type asnDownloadHooks struct {
	client *http.Client
	// randN returns a uniform value in [0, n).
	randN func(n int64) int64
}
