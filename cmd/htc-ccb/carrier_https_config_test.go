package main

import (
	"strings"
	"testing"
	"time"
)

// An https:// next hop is a carrier reached over HTTP like wss://, so it gets
// the same client credential, CA and proxy arrangements.
func TestHTTPSNextHopGetsTheCarrierClientSettings(t *testing.T) {
	cc, err := buildSettings(t, `
CCB_CARRIER_TOKEN = a-token
CCB_CARRIER_PROXY = http://squid.example:3128
CCB_CARRIER_POLL_HOLD = 15
`, "https://outside.example/ccb/tunnel", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cc.token != "a-token" {
		t.Errorf("token = %q; an https:// next hop did not get the carrier token", cc.token)
	}
	if cc.proxy == nil {
		t.Error("an https:// next hop did not get the carrier proxy")
	}
	if cc.pollHold != 15*time.Second {
		t.Errorf("pollHold = %s, want 15s", cc.pollHold)
	}
	if cc.fallback {
		t.Error("CCB_CARRIER_FALLBACK is on by default")
	}
}

func TestCarrierFallbackKnob(t *testing.T) {
	cc, err := buildSettings(t, "CCB_CARRIER_FALLBACK = HTTPS\n", "wss://outside.example/ccb/tunnel", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cc.fallback {
		t.Error("CCB_CARRIER_FALLBACK = HTTPS did not turn the fallback on")
	}
	_, err = buildSettings(t, "CCB_CARRIER_FALLBACK = websocket\n", "wss://outside.example/ccb/tunnel", nil)
	if err == nil || !strings.Contains(err.Error(), "CCB_CARRIER_FALLBACK") {
		t.Errorf("an unknown CCB_CARRIER_FALLBACK value: %v, want an error naming the knob", err)
	}
}

// An https:// listener is the same listener as wss://, and needs the same
// certificate.
func TestHTTPSListenerNeedsACertificate(t *testing.T) {
	_, err := buildSettings(t, "CCB_CARRIER_LISTEN = https://0.0.0.0:443/ccb/tunnel\n", "", nil)
	if err == nil || !strings.Contains(err.Error(), "CCB_CARRIER_TLS_CERT") {
		t.Fatalf("an https:// listener with no certificate: %v, want a refusal naming CCB_CARRIER_TLS_CERT", err)
	}
}
