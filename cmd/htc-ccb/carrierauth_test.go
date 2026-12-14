package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/htcondor/cedar/security"
	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

// buildSettings resolves carrier settings from config text, as run does.
func buildSettings(t *testing.T, text string, nextHop string, up *ccbserver.UpstreamConfig) (carrierSettings, error) {
	t.Helper()
	cfg := testConfig(t, text)
	return buildCarrierSettings(cfg, &security.SecurityConfig{}, nextHop, up, quietLogger())
}

// TestCarrierAuthDefaultsToToken pins backward compatibility: an existing
// configuration that says nothing about CCB_CARRIER_AUTH keeps requiring a
// bearer token on both sides.
func TestCarrierAuthDefaultsToToken(t *testing.T) {
	cc, err := buildSettings(t, `
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
`, "ws://outside:443/ccb/tunnel", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cc.unauthenticated {
		t.Fatal("CCB_CARRIER_AUTH defaulted to none; existing deployments would stop presenting a token")
	}
	if cc.verify == nil {
		t.Fatal("no token verifier was built for a ws:// listener by default")
	}
	if cc.tokenSource == nil && cc.token == "" {
		t.Fatal("no client credential was arranged by default")
	}
}

// TestCarrierAuthNoneDropsCredentials: with the knob set, no verifier is built
// and no token is discovered -- so nothing reaches a proxy, and a node without
// a token can still dial.
func TestCarrierAuthNoneDropsCredentials(t *testing.T) {
	cc, err := buildSettings(t, `
CCB_CARRIER_AUTH = none
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
CCB_CARRIER_TOKEN = a-token-that-must-not-be-sent
`, "ws://outside:443/ccb/tunnel", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cc.unauthenticated {
		t.Fatal("CCB_CARRIER_AUTH = none was not honored")
	}
	if cc.verify != nil {
		t.Fatal("a token verifier was built although the carrier is unauthenticated")
	}
	if cc.token != "" || cc.tokenSource != nil {
		t.Fatalf("a client credential survived CCB_CARRIER_AUTH = none (token=%q source=%v)", cc.token, cc.tokenSource != nil)
	}
	if cc.sciTokens != nil {
		t.Fatal("SciToken map machinery was wired for an unauthenticated carrier")
	}
}

// TestCarrierAuthRejectsUnknownValue: a typo must stop the daemon rather than
// silently picking a mode the operator did not ask for.
func TestCarrierAuthRejectsUnknownValue(t *testing.T) {
	_, err := buildSettings(t, `
CCB_CARRIER_AUTH = optional
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
`, "", nil)
	if err == nil {
		t.Fatal("an unrecognized CCB_CARRIER_AUTH was accepted")
	}
	if !strings.Contains(err.Error(), "CCB_CARRIER_AUTH") {
		t.Fatalf("error does not name the knob: %v", err)
	}
}

// TestCarrierAuthCaseAndSpace: HTCondor configs are written by hand.
func TestCarrierAuthCaseAndSpace(t *testing.T) {
	for _, v := range []string{"none", "None", "NONE", "  none  "} {
		cc, err := buildSettings(t, "CCB_CARRIER_AUTH = "+v+"\nCCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel\n", "", nil)
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		if !cc.unauthenticated {
			t.Fatalf("%q was not read as none", v)
		}
	}
}

// TestCarrierLimitsFromConfig: the DoS knobs reach the settings, and absent
// ones leave the defaults in place for the transport to resolve.
func TestCarrierLimitsFromConfig(t *testing.T) {
	cc, err := buildSettings(t, `
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
CCB_CARRIER_MAX_SESSIONS = 32
CCB_CARRIER_MAX_PER_SOURCE = 4
CCB_CARRIER_PIPE_PROBATION = 15
`, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cc.maxSessions != 32 || cc.maxPerSource != 4 {
		t.Fatalf("limits = %d/%d, want 32/4", cc.maxSessions, cc.maxPerSource)
	}
	if cc.probation != 15*time.Second {
		t.Fatalf("probation = %v, want 15s", cc.probation)
	}

	bare, err := buildSettings(t, "CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel\n", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if bare.maxSessions != 0 || bare.maxPerSource != 0 || bare.probation != 0 || bare.probationOff {
		t.Fatalf("unset limits should stay zero so the transport defaults apply, got %d/%d/%v off=%v",
			bare.maxSessions, bare.maxPerSource, bare.probation, bare.probationOff)
	}
}

// TestCarrierProbationZeroMeansOff: an explicit 0 must disable probation, not
// silently fall back to the default -- otherwise an operator who turned it off
// would still have pipes dropped.
func TestCarrierProbationZeroMeansOff(t *testing.T) {
	cc, err := buildSettings(t, `
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
CCB_CARRIER_PIPE_PROBATION = 0
`, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cc.probationOff {
		t.Fatal("CCB_CARRIER_PIPE_PROBATION = 0 did not disable probation")
	}
	if cc.probation != 0 {
		t.Fatalf("probation = %v, want 0 when disabled", cc.probation)
	}
}

// TestCarrierTokenFromConfiguredTokenDirectory: the carrier finds its IDTOKEN
// in SEC_TOKEN_DIRECTORY as set in HTCondor configuration, the directory the
// CEDAR client uses, not only when the variable is in the environment.
func TestCarrierTokenFromConfiguredTokenDirectory(t *testing.T) {
	for _, v := range []string{"BEARER_TOKEN", "BEARER_TOKEN_FILE", "SEC_TOKEN_DIRECTORY"} {
		t.Setenv(v, "")
	}
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "glidein"), []byte("configured-dir-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cc, err := buildSettings(t, "SEC_TOKEN_DIRECTORY = "+dir+"\n", "wss://outside:443/ccb/tunnel", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cc.tokenSource == nil {
		t.Fatal("no token source was arranged")
	}
	tok, err := cc.tokenSource(context.Background())
	if err != nil {
		t.Fatalf("token source: %v", err)
	}
	if tok != "configured-dir-token" {
		t.Fatalf("token source returned %q, not the token in the configured SEC_TOKEN_DIRECTORY", tok)
	}
}

// TestCarrierAdmissionKnobsFromConfig: the first-bytes deadline and the
// per-source cap on unauthorized pipes reach the settings; unset, they leave
// the defaults (15 s, no cap), and an explicit 0 turns the deadline off.
func TestCarrierAdmissionKnobsFromConfig(t *testing.T) {
	cc, err := buildSettings(t, `
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
CCB_CARRIER_PIPE_FIRST_BYTES = 7
CCB_CARRIER_MAX_UNAUTHORIZED_PER_SOURCE = 12
`, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cc.firstBytes != 7*time.Second || cc.firstBytesOff {
		t.Fatalf("first bytes = %v off=%v, want 7s", cc.firstBytes, cc.firstBytesOff)
	}
	if cc.maxUnauthPerSource != 12 {
		t.Fatalf("unauthorized per source = %d, want 12", cc.maxUnauthPerSource)
	}

	bare, err := buildSettings(t, "CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel\n", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if bare.firstBytes != 0 || bare.firstBytesOff || bare.maxUnauthPerSource != 0 {
		t.Fatalf("unset knobs should stay zero, got %v off=%v cap=%d", bare.firstBytes, bare.firstBytesOff, bare.maxUnauthPerSource)
	}

	off, err := buildSettings(t, `
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
CCB_CARRIER_PIPE_FIRST_BYTES = 0
`, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !off.firstBytesOff {
		t.Fatal("CCB_CARRIER_PIPE_FIRST_BYTES = 0 did not turn the deadline off")
	}
}

// The stream cap reaches the settings; unset it stays zero for the default,
// and an explicit 0 turns it off.
func TestCarrierStreamKnobFromConfig(t *testing.T) {
	cc, err := buildSettings(t, `
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
CCB_CARRIER_MAX_UNAUTHORIZED_STREAMS = 6
`, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cc.unauthStreams != 6 || cc.unauthStreamsOff {
		t.Fatalf("settings %d/%v", cc.unauthStreams, cc.unauthStreamsOff)
	}
	bare, err := buildSettings(t, "CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel\n", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if bare.unauthStreams != 0 || bare.unauthStreamsOff {
		t.Fatal("unset knobs should stay zero so the defaults apply")
	}
	off, err := buildSettings(t, `
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
CCB_CARRIER_MAX_UNAUTHORIZED_STREAMS = 0
`, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !off.unauthStreamsOff {
		t.Fatal("an explicit 0 did not turn the stream cap off")
	}
}

// The HTTPS carrier's session limit and the limit on pipes not yet
// authorized reach the settings; unset, they stay zero for the defaults.
func TestCarrierSessionKnobsFromConfig(t *testing.T) {
	cc, err := buildSettings(t, `
CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel
CCB_CARRIER_HTTPS_MAX_SESSIONS = 64
CCB_CARRIER_MAX_UNAUTHORIZED = 2048
`, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cc.httpsMaxSessions != 64 || cc.maxUnauthorized != 2048 {
		t.Fatalf("settings %d/%d, want 64/2048", cc.httpsMaxSessions, cc.maxUnauthorized)
	}
	bare, err := buildSettings(t, "CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel\n", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if bare.httpsMaxSessions != 0 || bare.maxUnauthorized != 0 {
		t.Fatal("unset knobs should stay zero so the defaults apply")
	}
}

// CCB_CARRIER_HTTPS_AUTHORIZED_BYTES: unset leaves the default, a size sets
// it, and 0 turns it off.
func TestCarrierHTTPSAuthorizedBytes(t *testing.T) {
	for text, want := range map[string]int64{
		"": 0,
		"CCB_CARRIER_HTTPS_AUTHORIZED_BYTES = 512M": 512 << 20,
		"CCB_CARRIER_HTTPS_AUTHORIZED_BYTES = 0":    -1,
	} {
		cc, err := buildSettings(t, "CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel\n"+text+"\n", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		if cc.httpsAuthorizedBytes != want {
			t.Errorf("%q: %d, want %d", text, cc.httpsAuthorizedBytes, want)
		}
	}
	if _, err := buildSettings(t, "CCB_CARRIER_LISTEN = ws://127.0.0.1:18080/ccb/tunnel\nCCB_CARRIER_HTTPS_AUTHORIZED_BYTES = lots\n", "", nil); err == nil {
		t.Error("a bad size was accepted")
	}
}

// The trust file defaults to $(SPOOL), CCB_TRUST_FILE moves it, and the
// broker warns when condor_preen would delete it.
func TestTrustFileAndPreen(t *testing.T) {
	cfg := testConfig(t, "SPOOL = /var/lib/condor/spool\n")
	if got := trustFilePath(cfg); got != "/var/lib/condor/spool/htc-ccb-trust.json" {
		t.Fatalf("default %q", got)
	}
	cfg = testConfig(t, "SPOOL = /var/lib/condor/spool\nCCB_TRUST_FILE = /srv/ccb/trust.json\n")
	if got := trustFilePath(cfg); got != "/srv/ccb/trust.json" {
		t.Fatalf("CCB_TRUST_FILE gave %q", got)
	}

	log, err := logging.New(&logging.Config{OutputPath: filepath.Join(t.TempDir(), "log")})
	if err != nil {
		t.Fatal(err)
	}
	warned := func(text string) bool {
		c := testConfig(t, text)
		return warnTrustFilePreen(log, c, trustFilePath(c))
	}
	if !warned("SPOOL = /var/lib/condor/spool\n") {
		t.Error("no warning with VALID_SPOOL_FILES unset")
	}
	if warned("SPOOL = /var/lib/condor/spool\nVALID_SPOOL_FILES = job_queue.log htc-ccb-trust.json*\n") {
		t.Error("a warning with the file named")
	}
	if warned("SPOOL = /var/lib/condor/spool\nCCB_TRUST_FILE = /srv/ccb/trust.json\n") {
		t.Error("a warning for a file outside SPOOL")
	}
}
