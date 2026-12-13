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
	if len(got) != 2 || got[0][1] != "htc-ccb-asn" || got[1][1] != "htc-ccb-sessions.db" {
		t.Fatalf("nothing listed: %q", got)
	}
	cfg.Set("VALID_SPOOL_FILES", "job_queue.log, HTC-CCB-ASN htc-ccb-sessions.db*")
	if got := preenedSpoolFiles(cfg, dl); len(got) != 0 {
		t.Errorf("both listed: %q", got)
	}
	cfg.Set("VALID_SPOOL_FILES", "")
	if got := preenedSpoolFiles(cfg, ccbserver.ASNDownload{Prefixes: true, Dir: "/srv/asn"}); len(got) != 1 {
		t.Errorf("a directory outside SPOOL, and the sessions file: %q", got)
	}
	if got := preenedSpoolFiles(cfg, ccbserver.ASNDownload{Dir: "/var/lib/condor/spool/htc-ccb-asn"}); len(got) != 1 {
		t.Errorf("downloads off: %q", got)
	}
}
