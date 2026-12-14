package ccbserver

import (
	"os"
	"path/filepath"
	"testing"
)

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

// TestASNDownloadDirKnobs: a relative download directory is refused, and
// a relative SPOOL turns the default download off rather than failing.
func TestASNDownloadDirKnobs(t *testing.T) {
	for name, cfg := range map[string]map[string]string{
		"relative dir knob": {"CCB_LIMIT_ASN_DOWNLOAD_DIR": "asn"},
	} {
		if _, err := LimitsFromConfig(mapConfig(cfg)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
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
	if err := os.WriteFile(filepath.Join(dir, "pfx2as-v4.gz"), []byte("garbage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l = downloadLimits(dir, poolClass)
	l.ASNFiles = []string{admin}
	if srv, _, err = asnServer(t, l); err != nil || classOf(srv, "198.51.100.1") != "POOL" {
		t.Errorf("a broken download kept the administrator's file out (%v)", err)
	}
}
