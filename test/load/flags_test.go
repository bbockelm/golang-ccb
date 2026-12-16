//go:build unix

package main

import (
	"context"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRemoteRefusesUnwantedTraffic: only a broker the command started may be
// attacked, restarted or configured.
func TestRemoteRefusesUnwantedTraffic(t *testing.T) {
	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"-attack=garbage=1", "-restarts=1", "-config=A=B"} {
		_, err := run(context.Background(), []string{"pool", "-broker", "192.0.2.1:9618", "-token-file", tok, extra}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "only for a broker this command starts") {
			t.Errorf("%s with -broker: err = %v, want it refused", extra, err)
		}
	}
	if _, err := run(context.Background(), []string{"pool", "-broker", "192.0.2.1:9618"}, io.Discard); err == nil {
		t.Error("-broker without -token-file was accepted")
	}
}

func TestParseAttacks(t *testing.T) {
	got, err := parseAttacks("garbage=50, badtoken=0.5")
	if err != nil || len(got) != 2 || got["garbage"] != 50 || got["badtoken"] != 0.5 {
		t.Errorf("parseAttacks = %v, %v", got, err)
	}
	for _, bad := range []string{"smurf=1", "garbage", "garbage=0", "garbage=x"} {
		if _, err := parseAttacks(bad); err == nil {
			t.Errorf("parseAttacks(%q) was accepted", bad)
		}
	}
}

func TestSource(t *testing.T) {
	if got := source(targetNet, 300).String(); got != "127.1.1.45" {
		t.Errorf("source 300 = %s, want 127.1.1.45", got)
	}
}

// With no address of its own, a daemon is named after the machine: a broker's
// log then says which of several machines it is on.
func TestTargetName(t *testing.T) {
	host, err := os.Hostname()
	if err != nil {
		t.Skip(err)
	}
	if got, want := (&target{}).name(), "load "+host; got != want {
		t.Errorf("no address: name %q, want %q", got, want)
	}
	if got, want := (&target{src: netip.MustParseAddr("127.1.2.3")}).name(), "load 127.1.2.3"; got != want {
		t.Errorf("with an address: name %q, want %q", got, want)
	}
}
