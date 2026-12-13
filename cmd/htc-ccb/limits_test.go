package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/htcondor/cedar/security"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// TestBrokerLimitsDerivesSpliceCap: with CCB_LIMIT_MAX_SPLICES_TOTAL unset the
// broker-wide relay cap comes from the descriptor limit; set, even to 0, it
// is what the administrator said.
func TestBrokerLimitsDerivesSpliceCap(t *testing.T) {
	n := descriptorLimit()
	if n == 0 {
		t.Skip("no finite descriptor limit on this platform")
	}
	cfg := config.NewEmpty()
	l, err := brokerLimits(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := int(n / spliceDescriptorShare); l.Total.MaxSplices != want {
		t.Errorf("derived MaxSplices = %d, want %d", l.Total.MaxSplices, want)
	}
	cfg.Set("CCB_LIMIT_MAX_SPLICES_TOTAL", "0")
	if l, err = brokerLimits(cfg, false); err != nil || l.Total.MaxSplices != 0 {
		t.Errorf("explicit 0 gave %d, %v; want unlimited", l.Total.MaxSplices, err)
	}
}

// TestReloadLimitsKeepsPolicyOnError: a reconfig whose limits do not parse
// leaves the policy in force alone.
func TestReloadLimitsKeepsPolicyOnError(t *testing.T) {
	log, err := logging.New(&logging.Config{OutputPath: filepath.Join(t.TempDir(), "log")})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ccbserver.New(ccbserver.Config{
		PublicAddress: "127.0.0.1:1",
		Security:      plaintextTestSec(),
		Limits:        ccbserver.Limits{Default: ccbserver.ClassLimits{MaxPending: 3}},
	})
	if err != nil {
		t.Fatal(err)
	}
	bad := config.NewEmpty()
	bad.Set("CCB_LIMIT_REQUEST_RATE", "fast")
	reloadLimits(log, srv, bad)
	if got := srv.Limits().Default.MaxPending; got != 3 {
		t.Errorf("after a bad reconfig MaxPending = %d, want the previous 3", got)
	}
	good := config.NewEmpty()
	good.Set("CCB_LIMIT_MAX_PENDING", "9")
	reloadLimits(log, srv, good)
	if got := srv.Limits().Default.MaxPending; got != 9 {
		t.Errorf("after a good reconfig MaxPending = %d, want 9", got)
	}
}

// TestReloadLimitsReloadsASNFiles: CCB_LIMIT_ASN_FILES is loaded with the
// limits, reloaded on reconfig when it changes, and a reconfig whose file
// cannot be loaded keeps the table and applies the rest.
func TestReloadLimitsReloadsASNFiles(t *testing.T) {
	dir := t.TempDir()
	log, err := logging.New(&logging.Config{OutputPath: filepath.Join(dir, "log")})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "v4.pfx2as")
	write := func(data string, mtime time.Time) {
		if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Unix(1_800_000_000, 0)
	write("198.51.100.0\t24\t64496\n", t0)
	cfg := config.NewEmpty()
	cfg.Set("CCB_LIMIT_ASN_FILES", file)
	cfg.Set("CCB_LIMIT_CLASSES", "POOL")
	cfg.Set("CCB_LIMIT_POOL_ASNS", "AS64496")
	l, err := brokerLimits(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ccbserver.New(ccbserver.Config{PublicAddress: "127.0.0.1:1", Security: plaintextTestSec(), Limits: l})
	if err != nil {
		t.Fatal(err)
	}
	first := srv.Limits().ASNTable
	if first == nil || first.Info().PrefixesV4 != 1 {
		t.Fatal("the ASN files were not loaded")
	}
	write("198.51.100.0\t24\t64496\n203.0.113.0\t24\t64497\n", t0.Add(time.Hour))
	reloadLimits(log, srv, cfg)
	second := srv.Limits().ASNTable
	if second == first || second.Info().PrefixesV4 != 2 {
		t.Fatal("a changed ASN file was not reloaded")
	}
	write("", t0.Add(2*time.Hour))
	cfg.Set("CCB_LIMIT_MAX_PENDING", "9")
	reloadLimits(log, srv, cfg)
	if srv.Limits().ASNTable != second || srv.Limits().Default.MaxPending != 9 {
		t.Error("an empty ASN file did not keep the table and apply the rest")
	}
}

func plaintextTestSec() *security.SecurityConfig {
	return &security.SecurityConfig{
		Authentication: security.SecurityNever,
		Encryption:     security.SecurityNever,
		Integrity:      security.SecurityNever,
	}
}

// TestBrokerLimitsInsideBrokerDoesNotDownload: an inside broker downloads
// the ASN data only when told to; an outside one does by default.
func TestBrokerLimitsInsideBrokerDoesNotDownload(t *testing.T) {
	cfg := config.NewEmpty()
	cfg.Set("SPOOL", t.TempDir())
	l, err := brokerLimits(cfg, false)
	if err != nil || !l.ASNDownload.Prefixes || !l.ASNDownload.Orgs {
		t.Fatalf("outside broker: %+v, %v", l.ASNDownload, err)
	}
	if l, err = brokerLimits(cfg, true); err != nil || l.ASNDownload.Prefixes || l.ASNDownload.Orgs {
		t.Fatalf("inside broker: %+v, %v", l.ASNDownload, err)
	}
	cfg.Set("CCB_LIMIT_ASN_DOWNLOAD", "true")
	if l, err = brokerLimits(cfg, true); err != nil || !l.ASNDownload.Prefixes || !l.ASNDownload.Orgs {
		t.Fatalf("inside broker told to download: %+v, %v", l.ASNDownload, err)
	}
	cfg.Set("CCB_LIMIT_ASN_ORG_DOWNLOAD", "false")
	if l, err = brokerLimits(cfg, true); err != nil || !l.ASNDownload.Prefixes || l.ASNDownload.Orgs {
		t.Fatalf("inside broker, prefixes only: %+v, %v", l.ASNDownload, err)
	}
}
