package ccbserver

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const orgTestData = `# format: aut|changed|aut_name|org_id|opaque_id|source
64496|20120224|EXAMPLE-AS|EX-ARIN|e5e3_ARIN|ARIN
64497|20120224|OTHER-AS|OT-RIPE|x_RIPE|RIPE
64498|20120224|LOST-AS|NOWHERE|x|ARIN
bogus|20120224|BAD|EX-ARIN|x|ARIN
64499|20120224|EXAMPLE-AS-2|EX-ARIN|e5e3_ARIN|ARIN
# format: org_id|changed|org_name|country|source
EX-ARIN|20120130|Example Networks, Inc.|US|ARIN
OT-RIPE|20120130|Other GmbH|DE|RIPE
`

// orgFile makes an organizations file naming n AS numbers from first, each
// held by its own organization.
func orgFile(first uint32, n int) string {
	var b strings.Builder
	b.WriteString("# format: aut|changed|aut_name|org_id|opaque_id|source\n")
	for i := range n {
		fmt.Fprintf(&b, "%d|20260101|AS-%d|ORG-%d|x|ARIN\n", first+uint32(i), i, i)
	}
	b.WriteString("# format: org_id|changed|org_name|country|source\n")
	for i := range n {
		fmt.Fprintf(&b, "ORG-%d|20260101|Org %d|US|ARIN\n", i, i)
	}
	return b.String()
}

func TestParseASNOrgTable(t *testing.T) {
	for _, data := range [][]byte{[]byte(orgTestData), gz(t, orgTestData)} {
		tbl, err := ParseASNOrgTable("test", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		for asn, want := range map[uint32]ASNOrg{
			64496: {"Example Networks, Inc.", "US"},
			64497: {"Other GmbH", "DE"},
			64499: {"Example Networks, Inc.", "US"},
		} {
			if got, ok := tbl.Lookup(asn); !ok || got != want {
				t.Errorf("Lookup(%d) = %+v, %v; want %+v", asn, got, ok, want)
			}
		}
		for _, asn := range []uint32{64498, 1, 0, 4294967295} {
			if got, ok := tbl.Lookup(asn); ok {
				t.Errorf("Lookup(%d) = %+v", asn, got)
			}
		}
		i := tbl.Info()
		if i.ASNs != 3 || i.Orgs != 2 || i.Skipped != 2 { // "bogus", and 64498's unknown org
			t.Errorf("info %+v", i)
		}
		if got := tbl.orgText([]uint32{64496, 64498, 64497}); got != "AS64496 Example Networks, Inc. (US); AS64497 Other GmbH (DE)" {
			t.Errorf("orgText = %q", got)
		}
	}
	var none *ASNOrgTable
	if _, ok := none.Lookup(64496); ok || none.orgText([]uint32{64496}) != "" {
		t.Error("a nil table names an organization")
	}
}

// TestParseASNOrgTableByFieldName: the columns are found by the format
// line's names; the last record for an AS number wins; names are cleaned.
func TestParseASNOrgTableByFieldName(t *testing.T) {
	long := strings.Repeat("é", 150) // 300 bytes
	data := "# format: org_id|country|org_name\n" +
		"A|NL|First\x07Org\n" +
		"B||" + long + "\n" +
		"# some comment\n" +
		"# format: source|org_id|aut\n" +
		"RIPE|A|64500\n" +
		"RIPE|B|64500\n" + // later record wins
		"RIPE|A|64501\n" +
		"RIPE|B|64502\n"
	tbl, err := ParseASNOrgTable("test", strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if o, _ := tbl.Lookup(64501); o != (ASNOrg{"First Org", "NL"}) {
		t.Errorf("64501: %+v", o)
	}
	o, _ := tbl.Lookup(64500)
	if o.Country != "" || len(o.Name) > maxOrgField || !strings.HasPrefix(o.Name, "éé") || !strings.HasSuffix(o.Name, "é") {
		t.Errorf("64500: %q (%d bytes)", o.Name, len(o.Name))
	}
}

func TestParseASNOrgTableRejects(t *testing.T) {
	for name, data := range map[string]string{
		"empty":        "",
		"html":         "<html><body>Not Found</body></html>\n",
		"no orgs":      "# format: aut|org_id\n64500|A\n",
		"no AS":        "# format: org_id|org_name|country\nA|Org|US\n",
		"unknown head": "# format: x|y\n1|2\n",
	} {
		if _, err := ParseASNOrgTable("test", strings.NewReader(data)); !errors.Is(err, ErrASNOrgFileEmpty) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	full := gz(t, orgTestData)
	if _, err := ParseASNOrgTable("test", bytes.NewReader(full[:len(full)-6])); err == nil {
		t.Error("a truncated gzip stream parsed")
	}
}
