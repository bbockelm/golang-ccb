package main

import (
	"net"
	"strings"
	"testing"
)

func TestWebTransportNextHopSettings(t *testing.T) {
	const wts = "wts://outside.example/ccb/tunnel"
	for _, tc := range []struct {
		fallback, hop        string
		https, only, refused bool
	}{
		{"", wts, false, false, false},
		{"wss", wts, false, false, false},
		{"https", wts, true, false, false},
		{"none", wts, false, true, false},
		{"udp", wts, false, false, true},
		{"wss", "wss://outside.example/ccb/tunnel", false, false, true},
		{"none", "wss://outside.example/ccb/tunnel", false, true, false},
	} {
		cc, err := buildSettings(t, "CCB_CARRIER_TOKEN = a-token\nCCB_CARRIER_FALLBACK = "+tc.fallback+"\n", tc.hop, nil)
		if tc.refused {
			if err == nil || !strings.Contains(err.Error(), "CCB_CARRIER_FALLBACK") {
				t.Errorf("%q to %s: %v, want an error naming the knob", tc.fallback, tc.hop, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q to %s: %v", tc.fallback, tc.hop, err)
			continue
		}
		if cc.fallback != tc.https || cc.webTransportOnly != tc.only {
			t.Errorf("%q to %s: https %v, only %v", tc.fallback, tc.hop, cc.fallback, cc.webTransportOnly)
		}
		if cc.token != "a-token" || cc.proxy == nil {
			t.Errorf("%s did not get the carrier's client settings", tc.hop)
		}
	}
}

func TestWebTransportListenerSettings(t *testing.T) {
	for conf, want := range map[string]string{
		"CCB_CARRIER_LISTEN = wts://0.0.0.0:443/x\n":                                 "wss://",
		"CCB_CARRIER_LISTEN = ws://0.0.0.0:80/x\nCCB_CARRIER_WEBTRANSPORT = TRUE\n":  "CCB_CARRIER_WEBTRANSPORT",
		"CCB_CARRIER_WEBTRANSPORT = TRUE\n":                                          "CCB_CARRIER_WEBTRANSPORT",
		"CCB_CARRIER_LISTEN = fs:/tmp/ccb-tunnel\nCCB_CARRIER_WEBTRANSPORT = TRUE\n": "CCB_CARRIER_WEBTRANSPORT",
	} {
		if _, err := buildSettings(t, conf, "", nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want an error with %q", conf, err, want)
		}
	}
}

// TestBindCarrierEarlyBindsUDP: the UDP port is the TCP listener's, bound with
// it and only when asked for.
func TestBindCarrierEarlyBindsUDP(t *testing.T) {
	// The kernel picks a TCP port; the same UDP port is free but for bad luck.
	for range 5 {
		e := bindCarrierEarly(proxyConfig(t, "CCB_CARRIER_LISTEN = wss://127.0.0.1:0/x\nCCB_CARRIER_WEBTRANSPORT = TRUE"), false, "")
		if e.err != nil {
			e.close()
			continue
		}
		defer e.close()
		if e.udp == nil || e.udp.LocalAddr().(*net.UDPAddr).Port != e.ln.Addr().(*net.TCPAddr).Port {
			t.Fatalf("bound %v beside %v", e.udp, e.ln.Addr())
		}
		off := bindCarrierEarly(proxyConfig(t, "CCB_CARRIER_LISTEN = wss://127.0.0.1:0/x"), false, "")
		defer off.close()
		if off.err != nil || off.udp != nil {
			t.Errorf("with it off: %v, %v", off.udp, off.err)
		}
		return
	}
	t.Fatal("no port could be bound for both TCP and UDP")
}
