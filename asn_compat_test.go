package ccbserver_test

// Compile check: every ASN-related name ccbserver exported before the asn
// package, used with those signatures and method sets.

import (
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	ccbserver "github.com/bbockelm/golang-ccb"
)

var (
	_ func([]string, []io.Reader) (*ccbserver.ASNTable, error) = ccbserver.ParseASNTable
	_ func(...string) (*ccbserver.ASNTable, error)             = ccbserver.LoadASNTable
	_ func(string, io.Reader) (*ccbserver.ASNOrgTable, error)  = ccbserver.ParseASNOrgTable

	_ func(*ccbserver.ASNTable) ccbserver.ASNTableInfo                  = (*ccbserver.ASNTable).Info
	_ func(*ccbserver.ASNTable, netip.Addr) []uint32                    = (*ccbserver.ASNTable).Origins
	_ func(ccbserver.ASNTableInfo) time.Time                            = ccbserver.ASNTableInfo.OldestData
	_ func(*ccbserver.ASNLoader, []string) (*ccbserver.ASNTable, error) = (*ccbserver.ASNLoader).Load
	_ func(*ccbserver.ASNLoader)                                        = (*ccbserver.ASNLoader).Reset
	_ func(*ccbserver.ASNLoader) *ccbserver.ASNTable                    = (*ccbserver.ASNLoader).Table
	_ func(*ccbserver.ASNOrgTable) ccbserver.ASNOrgTableInfo            = (*ccbserver.ASNOrgTable).Info
	_ func(*ccbserver.ASNOrgTable, uint32) (ccbserver.ASNOrg, bool)     = (*ccbserver.ASNOrgTable).Lookup

	_ error = ccbserver.ErrASNFileEmpty
	_ error = ccbserver.ErrASNOrgFileEmpty
)

// Typed constants keep their types.
var (
	_ string        = ccbserver.DefaultASNPrefixURLV4
	_ string        = ccbserver.DefaultASNPrefixURLV6
	_ string        = ccbserver.DefaultASNOrgURL
	_ time.Duration = ccbserver.DefaultASNPrefixInterval
	_ time.Duration = ccbserver.DefaultASNOrgInterval
	_ time.Duration = ccbserver.MinASNDownloadInterval
	_ string        = ccbserver.ASNDownloadDirName
)

func TestASNCompat(t *testing.T) {
	// Struct fields, keyed.
	d := ccbserver.ASNDownload{Prefixes: true, Orgs: true, Dir: "/x", URLV4: "a", URLV6: "b", OrgURL: "c",
		Interval: time.Hour, OrgInterval: time.Hour}
	l := ccbserver.Limits{ASNDownload: d}
	_ = l
	var ldr ccbserver.ASNLoader
	ldr.Now = time.Now
	f := ccbserver.ASNFile{Path: "p", Size: 1, ModTime: time.Time{}}
	ti := ccbserver.ASNTableInfo{Files: []ccbserver.ASNFile{f}, PrefixesV4: 1, PrefixesV6: 1, Ranges: 1, OriginSets: 1,
		Skipped: 1, SkippedExamples: nil, LoadedAt: time.Time{}, LoadTime: 0}
	_ = ti
	oi := ccbserver.ASNOrgTableInfo{File: f, ASNs: 1, Orgs: 1, Skipped: 1, LoadedAt: time.Time{}}
	_ = oi
	o := ccbserver.ASNOrg{Name: "n", Country: "c"}
	_ = o
	var lim ccbserver.Limits
	tab := lim.ASNTable
	lim.ASNFiles = []string{"x"}
	_ = tab

	// Constants keep their values.
	if ccbserver.ASNDownloadDirName != "htc-ccb-asn" || ccbserver.MinASNDownloadInterval != time.Hour ||
		ccbserver.DefaultASNPrefixInterval != 24*time.Hour || ccbserver.DefaultASNOrgInterval != 7*24*time.Hour {
		t.Error("constants changed")
	}
	// Sentinel errors are the ones the code wraps.
	_, err := ccbserver.ParseASNTable([]string{"x"}, []io.Reader{eofReader{}})
	if !errors.Is(err, ccbserver.ErrASNFileEmpty) {
		t.Errorf("ParseASNTable empty: %v", err)
	}
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }
