package asn

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/asn/asntest"
)

// TestASNSharedDirReloadsWhatAnotherInstalled: two brokers share a
// download directory, and A installs a newer file. B's next attempt falls
// outside the half-interval window checkedElsewhere uses, so it does a real
// check, which finds A's file up to date. B must still reload: its table is
// the one it loaded before A's install.
func TestASNSharedDirReloadsWhatAnotherInstalled(t *testing.T) {
	f := newDLFixture(t)
	f.caida.Publish("v4", 1, "a.pfx2as.gz", gz(t, asntest.PrefixData("v4", 10, 64500)), t0)
	f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
	a := f.downloader()
	a.attempt(context.Background(), a.job(JobPrefixes))

	var bUpdates atomic.Int32
	b := newASNDownloader(f.cfg(), a.log, f.hooks, func() { bUpdates.Add(1) })
	b.attempt(context.Background(), b.job(JobPrefixes)) // B now has file 1 loaded (say)
	bUpdates.Store(0)

	age := func() {
		st, err := a.store.readState()
		if err != nil {
			t.Fatal(err)
		}
		st.Jobs[JobPrefixes].LastSuccess = time.Now().Add(-13 * time.Hour)
		if err := a.store.writeState(st); err != nil {
			t.Fatal(err)
		}
	}
	age() // B's check is old news to A
	// A installs file 2.
	newer := gz(t, asntest.PrefixData("v4", 12, 64501))
	f.caida.Publish("v4", 2, "b.pfx2as.gz", newer, t0.Add(24*time.Hour))
	a.attempt(context.Background(), a.job(JobPrefixes))
	if !bytes.Equal(readFile(t, a.store.current(asnSetV4)), newer) {
		t.Fatal("precondition: A did not install the newer file")
	}
	// Time passes: A's success is more than half an interval old when B checks.
	age()
	b.attempt(context.Background(), b.job(JobPrefixes))
	if bUpdates.Load() == 0 {
		t.Error("B never reloads the file A installed: its check finds it 'up to date' and reports no change")
	}
}

// TestASNServerDamageIsRefusedOnSecondSight: a file malformed on the
// server (trailing garbage after the gzip stream, with a Content-Length that
// matches) looks like damage in transit the first time. The same bytes
// damaged the same way a second time are refused, so it is not downloaded in
// full on every backoff retry until the file changes.
func TestASNServerDamageIsRefusedOnSecondSight(t *testing.T) {
	f := newDLFixture(t)
	bad := append(gz(t, orgTestData), []byte("junk")...)
	f.caida.SetOverride(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, asnSetOrg.latest) {
			return false
		}
		w.Header().Set("ETag", `"same"`)
		if r.Header.Get("If-None-Match") == `"same"` {
			w.WriteHeader(http.StatusNotModified)
			return true
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(bad)))
		_, _ = w.Write(bad)
		return true
	})
	d := f.downloader()
	j := d.job(JobOrgs)
	full := 0
	for range 5 {
		d.attempt(context.Background(), j)
		for _, r := range f.caida.Requests() {
			if r.Status == http.StatusOK {
				full++
			}
		}
	}
	if full > 2 || time.Until(j.next) < 24*time.Hour {
		t.Errorf("the same malformed file (same ETag) was downloaded in full %d times in 5 attempts; next in %v",
			full, time.Until(j.next))
	}
}

// TestASNPrefixServerDamageRefusedOnSecondSight: a prefix-to-AS file that
// arrives damaged the same way twice is refused by its path, and not
// downloaded again; damage that differs each time stays a retry.
func TestASNPrefixServerDamageRefusedOnSecondSight(t *testing.T) {
	f := newDLFixture(t)
	bad := append(gz(t, asntest.PrefixData("v4", 10, 64500)), []byte("junk")...)
	rel := f.caida.Publish("v4", 1, "a.pfx2as.gz", bad, t0)
	f.caida.Publish("v6", 1, "a6.pfx2as.gz", gz(t, asntest.PrefixData("v6", 10, 64500)), t0)
	d := f.downloader()
	j := d.job(JobPrefixes)
	d.attempt(context.Background(), j)
	if d.st.Files["v4"].Rejected != "" || time.Until(j.next) > asnRetryBase {
		t.Fatalf("first sight: rejected %q, next in %v; want a retry", d.st.Files["v4"].Rejected, time.Until(j.next))
	}
	d.attempt(context.Background(), j)
	if d.st.Files["v4"].Rejected != rel || time.Until(j.next) < 12*time.Hour {
		t.Fatalf("second sight: rejected %q, next in %v; want refused until the next scheduled check",
			d.st.Files["v4"].Rejected, time.Until(j.next))
	}
	f.caida.Requests()
	d.attempt(context.Background(), j)
	for _, r := range f.caida.Requests() {
		if strings.HasSuffix(r.Path, rel) {
			t.Error("a file refused as damaged on the server was downloaded again")
		}
	}
}
