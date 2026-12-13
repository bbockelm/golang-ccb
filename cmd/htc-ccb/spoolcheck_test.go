package main

import (
	"testing"

	"github.com/htcondor/golang-htcondor/config"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// TestPreenedSpoolFiles: what htc-ccb keeps directly in SPOOL is reported
// unless VALID_SPOOL_FILES names it; elsewhere it is not preen's business.
func TestPreenedSpoolFiles(t *testing.T) {
	dl := ccbserver.ASNDownload{Prefixes: true, Dir: "/var/lib/condor/spool/htc-ccb-asn"}
	cfg := config.NewEmpty()
	cfg.Set("SPOOL", "/var/lib/condor/spool")
	cfg.Set("CCB_SESSION_CACHE_FILE", "/var/lib/condor/spool/htc-ccb-sessions.db")
	got := preenedSpoolFiles(cfg, dl)
	if len(got) != 2 || got[0].entry != "htc-ccb-asn" || got[1].entry != "htc-ccb-sessions.db*" {
		t.Fatalf("nothing listed: %+v", got)
	}
	cfg.Set("VALID_SPOOL_FILES", "job_queue.log, htc-ccb-asn htc-ccb-sessions.db*")
	if got := preenedSpoolFiles(cfg, dl); len(got) != 0 {
		t.Errorf("both listed: %+v", got)
	}
	cfg.Set("VALID_SPOOL_FILES", "")
	if got := preenedSpoolFiles(cfg, ccbserver.ASNDownload{Prefixes: true, Dir: "/srv/asn"}); len(got) != 1 {
		t.Errorf("a directory outside SPOOL, and the sessions file: %+v", got)
	}
	if got := preenedSpoolFiles(cfg, ccbserver.ASNDownload{Dir: "/var/lib/condor/spool/htc-ccb-asn"}); len(got) != 1 {
		t.Errorf("downloads off: %+v", got)
	}
}

// TestPreenMatch follows HTCondor's matches_withwildcard_impl as preen
// calls it (case-sensitive, not prefix mode).
func TestPreenMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"htc-ccb-asn", "htc-ccb-asn", true},
		{"HTC-CCB-ASN", "htc-ccb-asn", false},
		{"htc-ccb-as?", "htc-ccb-asn", false},
		{"htc-ccb-as[n]", "htc-ccb-asn", false},
		{"htc-ccb-asn", "htc-ccb-asn2", false},
		{"*", "anything", true},
		{"htc-*", "htc-ccb-asn", true},
		{"htc-*", "htc-", true},
		{"htc-*", "ht", false},
		{"*-asn", "htc-ccb-asn", true},
		{"*-asn", "htc-ccb-asn-x", false},
		{"*ccb*", "htc-ccb-asn", true},
		{"*ccb*", "htc-asn", false},
		{"htc*asn", "htc-ccb-asn", true},
		{"htc*asn", "htc-ccb-asnx", false},
		{"htc*ccb*", "htc-x-ccb-y", true},
		{"htc*ccb*", "htc-x-cb-y", false},
		{"htc-ccb-sessions.db*", "htc-ccb-sessions.db-wal", true},
		{"htc-ccb-sessions.db*", "htc-ccb-sessions.db", true},
		// A second '*' inside the pattern is literal.
		{"a*b*c", "aXbYc", false},
		{"a*b*c", "aXb*c", true},
		{"*Offline*", "xOfflineLogy", true},
	} {
		if got := preenMatch(c.pattern, c.name); got != c.want {
			t.Errorf("preenMatch(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}
