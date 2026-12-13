package main

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// preenedSpoolFiles returns what htc-ccb keeps directly in SPOOL that
// condor_preen would remove: preen deletes every entry of SPOOL that
// VALID_SPOOL_FILES (or HTCondor's own SYSTEM_VALID_SPOOL_FILES) does not
// name. Each result is the path and the name to add.
func preenedSpoolFiles(cfg interface{ Get(string) (string, bool) }, dl ccbserver.ASNDownload) [][2]string {
	spool, ok := cfg.Get("SPOOL")
	if !ok || strings.TrimSpace(spool) == "" {
		return nil
	}
	spool = filepath.Clean(strings.TrimSpace(spool))
	var kept []string
	if dl.Prefixes || dl.Orgs {
		kept = append(kept, dl.Dir)
	}
	if v, ok := cfg.Get("CCB_SESSION_CACHE_FILE"); ok && strings.TrimSpace(v) != "" {
		kept = append(kept, strings.TrimSpace(v))
	}
	var valid []string
	for _, k := range []string{"VALID_SPOOL_FILES", "SYSTEM_VALID_SPOOL_FILES"} {
		v, _ := cfg.Get(k)
		valid = append(valid, strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })...)
	}
	var out [][2]string
	for _, p := range kept {
		p = filepath.Clean(p)
		if filepath.Dir(p) != spool {
			continue
		}
		name := filepath.Base(p)
		if !spoolNameListed(valid, name) {
			out = append(out, [2]string{p, name})
		}
	}
	return out
}

// spoolNameListed reports whether name matches an entry of a
// VALID_SPOOL_FILES list, which may use * wildcards. Case is ignored, which
// errs towards not warning.
func spoolNameListed(valid []string, name string) bool {
	name = strings.ToLower(name)
	for _, v := range valid {
		if ok, err := path.Match(strings.ToLower(v), name); err == nil && ok {
			return true
		}
	}
	return false
}

// warnPreenedSpoolFiles logs each file htc-ccb keeps in SPOOL that
// condor_preen would remove. A packaged htc-ccb.conf adds the download
// directory, but an upgrade keeps an administrator's edited copy of that
// file as it was.
func warnPreenedSpoolFiles(log *logging.Logger, cfg interface{ Get(string) (string, bool) }, dl ccbserver.ASNDownload) {
	for _, f := range preenedSpoolFiles(cfg, dl) {
		log.Warn(logging.DestinationGeneral, "condor_preen will remove this file from SPOOL; add its name to VALID_SPOOL_FILES",
			"path", f[0], "config", "VALID_SPOOL_FILES = $(VALID_SPOOL_FILES) "+f[1])
	}
}
