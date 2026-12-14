package asn

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// OrgTable names the organization that holds each AS number, as read
// from CAIDA's AS Organizations dataset (as2org). It is immutable once
// built and safe for concurrent use.
//
// The file has two kinds of record, each section introduced by a
// "# format:" line naming its fields, separated by "|":
//
//	# format: aut|changed|aut_name|org_id|opaque_id|source
//	64496|20120224|EXAMPLE-AS|EX-ARIN|..._ARIN|ARIN
//	# format: org_id|changed|org_name|country|source
//	EX-ARIN|20120130|Example Networks, Inc.|US|ARIN
//
// The fields are found by name, so a column added or moved does not break
// the parse.
type OrgTable struct {
	asns []uint32 // sorted
	orgs []uint32 // orgs[i] is the organization of asns[i]
	// Organization i's name is text[start[i]:cc[i]] and its country
	// text[cc[i]:start[i+1]].
	start []uint32
	cc    []uint32
	text  string

	info OrgTableInfo
}

// Org is an organization that holds an AS number.
type Org struct {
	Name    string
	Country string
}

// OrgTableInfo describes a loaded OrgTable.
type OrgTableInfo struct {
	// File is the file the table was read from.
	File File
	// ASNs counts the AS numbers with an organization, and Orgs the
	// organizations they name.
	ASNs, Orgs int
	// Skipped counts the records left out: lines that did not parse, and
	// AS records naming an organization the file does not have.
	Skipped int
	// LoadedAt is when the table was built.
	LoadedAt time.Time
}

// Info describes the table.
func (t *OrgTable) Info() OrgTableInfo {
	if t == nil {
		return OrgTableInfo{}
	}
	return t.info
}

// Lookup returns the organization that holds asn.
func (t *OrgTable) Lookup(asn uint32) (Org, bool) {
	if t == nil {
		return Org{}, false
	}
	i, ok := slices.BinarySearch(t.asns, asn)
	if !ok {
		return Org{}, false
	}
	o := t.orgs[i]
	return Org{Name: t.text[t.start[o]:t.cc[o]], Country: t.text[t.cc[o]:t.start[o+1]]}, true
}

// Describe renders the organizations of asns for a log line:
// "AS64496 Example Networks, Inc. (US); AS64497 ...". ASNs the table does
// not name are left out; "" if it names none.
func (t *OrgTable) Describe(asns []uint32) string {
	if t == nil {
		return ""
	}
	var parts []string
	for _, n := range asns {
		o, ok := t.Lookup(n)
		if !ok {
			continue
		}
		s := fmt.Sprintf("AS%d %s", n, o.Name)
		if o.Country != "" {
			s += " (" + o.Country + ")"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "; ")
}

// ErrOrgFileEmpty reports an AS organizations file in which no AS record
// names an organization the file has.
var ErrOrgFileEmpty = errors.New("no AS-to-organization records in the file")

// maxOrgField bounds an organization's name and country as kept: a longer
// one is cut, at a character boundary.
const maxOrgField = 200

// ParseOrgTable builds a table from AS organizations data, gzip-
// compressed or not. name labels r in messages. A file with no AS record
// that names an organization in it is an error; records that do not parse
// are skipped and counted.
func ParseOrgTable(name string, r io.Reader) (*OrgTable, error) {
	br, closeGz, err := maybeGunzip(name, r)
	if err != nil {
		return nil, err
	}
	defer closeGz()
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	p := orgParser{orgIdx: map[string]uint32{}}
	lineNo := 0
	for sc.Scan() {
		lineNo++
		p.line(sc.Bytes())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: line %d: %w", name, lineNo+1, err)
	}
	if uint64(p.text.Len()) > math.MaxUint32 {
		return nil, fmt.Errorf("%s: organization names too large", name)
	}
	t := p.build()
	if len(t.asns) == 0 {
		return nil, fmt.Errorf("%s: %w", name, ErrOrgFileEmpty)
	}
	return t, nil
}

// orgParser accumulates an AS organizations file.
type orgParser struct {
	ases    []asOrgRec
	orgIdx  map[string]uint32
	start   []uint32
	cc      []uint32
	text    strings.Builder
	skipped int
	section orgSection
	col     map[string]int
}

type asOrgRec struct {
	asn uint32
	org string
}

type orgSection int

const (
	orgSectionNone orgSection = iota
	orgSectionAS
	orgSectionOrg
)

func (p *orgParser) line(line []byte) {
	if len(bytes.TrimSpace(line)) == 0 {
		return
	}
	if line[0] == '#' {
		p.header(line)
		return
	}
	f := bytes.Split(line, []byte("|"))
	switch p.section {
	case orgSectionAS:
		p.asRecord(f)
	case orgSectionOrg:
		p.orgRecord(f)
	default:
		p.skipped++
	}
}

// header reads a "# format:" line, which starts a section; other comments
// are ignored.
func (p *orgParser) header(line []byte) {
	rest, ok := bytes.CutPrefix(bytes.TrimSpace(line[1:]), []byte("format:"))
	if !ok {
		return
	}
	p.col = map[string]int{}
	for i, f := range bytes.Split(bytes.TrimSpace(rest), []byte("|")) {
		p.col[string(bytes.TrimSpace(f))] = i
	}
	switch {
	case !hasCol(p.col, "org_id"):
		p.section = orgSectionNone
	case hasCol(p.col, "aut"):
		p.section = orgSectionAS
	case hasCol(p.col, "org_name"):
		p.section = orgSectionOrg
	default:
		p.section = orgSectionNone
	}
}

func (p *orgParser) field(f [][]byte, name string) ([]byte, bool) {
	i, ok := p.col[name]
	if !ok || i >= len(f) {
		return nil, false
	}
	return bytes.TrimSpace(f[i]), true
}

func (p *orgParser) asRecord(f [][]byte) {
	a, ok1 := p.field(f, "aut")
	o, ok2 := p.field(f, "org_id")
	n, ok3 := parseDecimal(a)
	if !ok1 || !ok2 || !ok3 || n == 0 || n > math.MaxUint32 || len(o) == 0 {
		p.skipped++
		return
	}
	p.ases = append(p.ases, asOrgRec{uint32(n), string(o)})
}

func (p *orgParser) orgRecord(f [][]byte) {
	id, ok1 := p.field(f, "org_id")
	nm, ok2 := p.field(f, "org_name")
	if !ok1 || !ok2 || len(id) == 0 {
		p.skipped++
		return
	}
	if _, dup := p.orgIdx[string(id)]; dup {
		return
	}
	c, _ := p.field(f, "country")
	p.orgIdx[string(id)] = uint32(len(p.start))
	p.start = append(p.start, uint32(p.text.Len()))
	p.text.WriteString(cleanOrgField(nm))
	p.cc = append(p.cc, uint32(p.text.Len()))
	p.text.WriteString(cleanOrgField(c))
}

// build resolves each AS number's organization. The last record for an AS
// number wins.
func (p *orgParser) build() *OrgTable {
	start := append(p.start, uint32(p.text.Len()))
	slices.SortStableFunc(p.ases, func(a, b asOrgRec) int {
		switch {
		case a.asn < b.asn:
			return -1
		case a.asn > b.asn:
			return 1
		}
		return 0
	})
	t := &OrgTable{start: start, cc: p.cc, text: p.text.String()}
	used := map[uint32]bool{}
	skipped := p.skipped
	for i, a := range p.ases {
		if i+1 < len(p.ases) && p.ases[i+1].asn == a.asn {
			continue
		}
		o, ok := p.orgIdx[a.org]
		if !ok {
			skipped++
			continue
		}
		t.asns = append(t.asns, a.asn)
		t.orgs = append(t.orgs, o)
		used[o] = true
	}
	t.asns = slices.Clip(t.asns)
	t.orgs = slices.Clip(t.orgs)
	t.info = OrgTableInfo{ASNs: len(t.asns), Orgs: len(used), Skipped: skipped}
	return t
}

func hasCol(col map[string]int, name string) bool {
	_, ok := col[name]
	return ok
}

// cleanOrgField makes a name safe to print: valid UTF-8, no control
// characters, at most maxOrgField bytes.
func cleanOrgField(b []byte) string {
	s := strings.ToValidUTF8(string(b), "�")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxOrgField {
		cut := maxOrgField
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return strings.TrimSpace(s)
}

// OrgLoader loads an AS organizations file, from the first of several
// candidates that loads, and reloads it only when it changes. The zero
// value is ready to use, and it is safe for concurrent use.
type OrgLoader struct {
	// Now, if set, is the clock LoadedAt is read from.
	Now func() time.Time

	mu    sync.Mutex
	table *OrgTable
	path  string
	stat  fileStat
	sum   [sha256.Size]byte
}

// Load returns the table read from the first of paths that loads, and
// whether it is a different table from the one returned before. errs
// collects why the paths before it did not load. If none loads it returns
// the table loaded before (nil if none) and the errors.
func (l *OrgLoader) Load(paths []string) (t *OrgTable, fresh bool, errs []error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, p := range paths {
		t, fresh, err := l.loadOne(p)
		if err == nil {
			return t, fresh, errs
		}
		errs = append(errs, err)
	}
	return l.table, false, errs
}

func (l *OrgLoader) loadOne(p string) (*OrgTable, bool, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, false, err
	}
	st := fileStat{fi.Size(), fi.ModTime()}
	if l.table != nil && p == l.path && sameStats([]fileStat{st}, []fileStat{l.stat}) {
		return l.table, false, nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, false, err
	}
	sum := sha256.Sum256(data)
	if l.table != nil && p == l.path && sum == l.sum {
		l.stat = st
		return l.table, false, nil
	}
	t, err := ParseOrgTable(p, bytes.NewReader(data))
	if err != nil {
		return nil, false, err
	}
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	t.info.LoadedAt = now()
	t.info.File = File{Path: p, Size: st.size, ModTime: st.mtime, SHA256: hex.EncodeToString(sum[:])}
	l.table, l.path, l.stat, l.sum = t, p, st, sum
	return t, true, nil
}

// Reset forgets the table loaded.
func (l *OrgLoader) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.table, l.path, l.stat, l.sum = nil, "", fileStat{}, [sha256.Size]byte{}
}
