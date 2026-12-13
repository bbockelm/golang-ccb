package main

import (
	"path/filepath"
	"strings"

	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// spoolExposure is something htc-ccb keeps directly in SPOOL that
// condor_preen would remove, and the VALID_SPOOL_FILES entry that keeps it.
type spoolExposure struct {
	path  string
	entry string
}

// preenedSpoolFiles returns what htc-ccb keeps directly in SPOOL that
// condor_preen would remove: preen deletes every entry of SPOOL that
// VALID_SPOOL_FILES (or HTCondor's own SYSTEM_VALID_SPOOL_FILES) does not
// name. The session cache is a SQLite database in WAL mode, so its -wal and
// -shm files must be named too.
func preenedSpoolFiles(cfg interface{ Get(string) (string, bool) }, dl ccbserver.ASNDownload) []spoolExposure {
	spool, ok := cfg.Get("SPOOL")
	if !ok || strings.TrimSpace(spool) == "" {
		return nil
	}
	spool = filepath.Clean(strings.TrimSpace(spool))
	type kept struct {
		path    string
		names   func(base string) []string
		entry   func(base string) string
		enabled bool
	}
	one := func(base string) []string { return []string{base} }
	var all []kept
	all = append(all, kept{dl.Dir, one, func(b string) string { return b }, dl.Prefixes || dl.Orgs})
	if v, ok := cfg.Get("CCB_SESSION_CACHE_FILE"); ok && strings.TrimSpace(v) != "" {
		all = append(all, kept{strings.TrimSpace(v),
			func(b string) []string { return []string{b, b + "-wal", b + "-shm"} },
			func(b string) string { return b + "*" }, true})
	}
	var valid []string
	for _, k := range []string{"VALID_SPOOL_FILES", "SYSTEM_VALID_SPOOL_FILES"} {
		v, _ := cfg.Get(k)
		valid = append(valid, strings.FieldsFunc(v, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
		})...)
	}
	var out []spoolExposure
	for _, k := range all {
		if !k.enabled || k.path == "" {
			continue
		}
		p := filepath.Clean(k.path)
		if filepath.Dir(p) != spool {
			continue
		}
		base := filepath.Base(p)
		for _, n := range k.names(base) {
			if !preenKeeps(valid, n) {
				out = append(out, spoolExposure{path: p, entry: k.entry(base)})
				break
			}
		}
	}
	return out
}

// preenKeeps reports whether condor_preen keeps a SPOOL entry called name:
// whether an entry of valid matches it as HTCondor's contains_withwildcard
// does.
func preenKeeps(valid []string, name string) bool {
	for _, v := range valid {
		if preenMatch(v, name) {
			return true
		}
	}
	return false
}

// preenMatch is HTCondor's matches_withwildcard_impl, case-sensitive and not
// in prefix mode, as condor_preen calls it: '*' is the only wildcard, and
// only the first one and one at the very end count. "*x" matches a name
// ending in x, "x*" one starting with x, "x*y" one starting with x and
// ending with y, "*x*" and "x*y*" one with x (or y after the x) anywhere
// after the start. A second '*' inside the pattern is literal.
func preenMatch(pattern, name string) bool {
	first := strings.IndexByte(pattern, '*')
	if first < 0 {
		return pattern == name
	}
	var start, end string
	prefix := false
	switch {
	case first == 0:
		end = pattern[1:]
	case first == len(pattern)-1:
		start = pattern[:first]
		prefix = true
	default:
		start, end = pattern[:first], pattern[first+1:]
	}
	if strings.HasSuffix(end, "*") {
		end = end[:len(end)-1]
		prefix = true
	}
	consumed := 0
	if start != "" {
		if !strings.HasPrefix(name, start) {
			return false
		}
		consumed = len(start)
	}
	if end == "" {
		return true
	}
	tail := name[consumed:]
	if prefix {
		return strings.Contains(tail, end)
	}
	return strings.HasSuffix(tail, end)
}

// warnPreenedSpoolFiles logs each file htc-ccb keeps in SPOOL that
// condor_preen would remove. A packaged htc-ccb.conf adds the download
// directory, but an upgrade keeps an administrator's edited copy of that
// file as it was.
func warnPreenedSpoolFiles(log *logging.Logger, cfg interface{ Get(string) (string, bool) }, dl ccbserver.ASNDownload) {
	for _, f := range preenedSpoolFiles(cfg, dl) {
		log.Warn(logging.DestinationGeneral, "condor_preen will remove this file from SPOOL; add its name to VALID_SPOOL_FILES",
			"path", f.path, "config", "VALID_SPOOL_FILES = $(VALID_SPOOL_FILES) "+f.entry)
	}
}
