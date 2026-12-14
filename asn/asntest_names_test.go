package asn_test

import (
	"testing"

	"github.com/bbockelm/golang-ccb/asn"
	"github.com/bbockelm/golang-ccb/asn/asntest"
)

// TestFakeCAIDANames: the fake serves the files under the names the
// downloader reads (asntest cannot import asn: asn's tests import it).
func TestFakeCAIDANames(t *testing.T) {
	if asntest.CreationLog != asn.CreationLog || asntest.LatestOrg != asn.LatestOrgFile {
		t.Errorf("asntest serves %q and %q; asn reads %q and %q", asntest.CreationLog, asntest.LatestOrg,
			asn.CreationLog, asn.LatestOrgFile)
	}
}
