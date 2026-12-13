package main

import (
	"testing"

	"github.com/htcondor/golang-htcondor/config"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// TestSpoolCheckMatchesPreen: condor_preen matches VALID_SPOOL_FILES
// case-sensitively (contains_withwildcard, anycase=false, in
// condor_utils/stl_string_utils.cpp), with '*' as its only wildcard. A
// listing that preen does not honour must still be warned about.
func TestSpoolCheckMatchesPreen(t *testing.T) {
	dl := ccbserver.ASNDownload{Prefixes: true, Dir: "/var/lib/condor/spool/htc-ccb-asn"}
	for _, valid := range []string{
		"HTC-CCB-ASN", // preen: strcmp, no match -> removed
		"htc-ccb-as?", // preen: '?' is literal -> removed
	} {
		cfg := config.NewEmpty()
		cfg.Set("SPOOL", "/var/lib/condor/spool")
		cfg.Set("VALID_SPOOL_FILES", valid)
		if got := preenedSpoolFiles(cfg, dl); len(got) != 1 {
			t.Errorf("VALID_SPOOL_FILES = %s: preen removes htc-ccb-asn, but no warning (%q)", valid, got)
		}
	}
}

// TestSpoolCheckSQLiteSidecars: the session cache is SQLite in WAL
// mode (golang-htcondor sessioncache/sqlite: journal_mode(WAL)), so SPOOL
// also holds <file>-wal and <file>-shm. Listing only the database name, as
// the warning suggests, leaves preen to delete the live WAL.
func TestSpoolCheckSQLiteSidecars(t *testing.T) {
	cfg := config.NewEmpty()
	cfg.Set("SPOOL", "/var/lib/condor/spool")
	cfg.Set("CCB_SESSION_CACHE_FILE", "/var/lib/condor/spool/htc-ccb-sessions.db")
	cfg.Set("VALID_SPOOL_FILES", "htc-ccb-sessions.db")
	if got := preenedSpoolFiles(cfg, ccbserver.ASNDownload{}); len(got) == 0 {
		t.Error("only the database is listed; preen removes htc-ccb-sessions.db-wal and -shm, but no warning")
	}
}
