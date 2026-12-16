//go:build linux

package main

import (
	"bytes"
	"context"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests need addresses throughout 127.0.0.0/8, which Linux has.

func buildBroker(t *testing.T) (bin string, creds *credentials) {
	t.Helper()
	if testing.Short() {
		t.Skip("runs htc-ccb")
	}
	if os.Geteuid() == 0 {
		t.Skip("htc-ccb refuses to run as root")
	}
	dir := t.TempDir()
	bin = filepath.Join(dir, "htc-ccb")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/bbockelm/golang-ccb/cmd/htc-ccb").CombinedOutput(); err != nil {
		t.Fatalf("building htc-ccb: %v\n%s", err, out)
	}
	creds, err := newCredentials(dir)
	if err != nil {
		t.Fatal(err)
	}
	return bin, creds
}

// TestChecks runs the limit checks against this tree's broker.
func TestChecks(t *testing.T) {
	bin, creds := buildBroker(t)
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if err := runCheck(context.Background(), c, bin, t.TempDir(), creds); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestChecksNoticeAMissingLimit: a check whose limit is not in force fails.
func TestChecksNoticeAMissingLimit(t *testing.T) {
	bin, creds := buildBroker(t)
	for _, c := range checks {
		switch c.config["CCB_LIMIT_BAN_MODE"] {
		case "observe":
			c.config = maps.Clone(c.config)
			c.config["CCB_LIMIT_BAN_MODE"] = "enforce"
		case "enforce":
			if c.config["CCB_LIMIT_LAB_PROBE_BAN"] != "" {
				c.config = map[string]string{"CCB_LIMIT_BAN_MODE": "enforce"}
			} else if c.config["CCB_LIMIT_AUTH_BAN_TIME"] == "60" {
				c.config = maps.Clone(c.config)
				c.config["CCB_LIMIT_VOUCH_TIME"] = "0" // vouching off
			} else {
				c.config = nil
			}
		default:
			c.config = nil
		}
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if err := runCheck(context.Background(), c, bin, t.TempDir(), creds); err == nil {
				t.Error("the check passed without its limit")
			}
		})
	}
}

// TestPool runs a small pool through steady load, unwanted traffic and a
// restart.
func TestPool(t *testing.T) {
	bin, _ := buildBroker(t)
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ok, err := run(ctx, []string{"pool", "-bin", bin, "-dir", t.TempDir(), "-targets", "100", "-sources", "20",
		"-duration", "3s", "-request-rate", "50", "-restarts", "1", "-reconnect", "2s", "-recover-within", "1m",
		"-attack", "garbage=5,badtoken=5,idle=5,flood=5", "-attackers", "5"}, &out)
	if err != nil || !ok {
		t.Fatalf("ok %v, err %v:\n%s", ok, err, out.String())
	}
	if !strings.Contains(out.String(), "100 lost, 100 back, 0 with another ccbid") {
		t.Errorf("the restart is not reported as every daemon returning:\n%s", out.String())
	}
}
