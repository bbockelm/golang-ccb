package main

import (
	"net"
	"strings"
	"testing"
)

func TestBindCarrierListenerBindsAWebSocketCarrier(t *testing.T) {
	for _, scheme := range []string{"ws", "wss", "http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			cfg := proxyConfig(t, "CCB_CARRIER_LISTEN = "+scheme+"://127.0.0.1:0/ccb/tunnel")
			ln, err := bindCarrierListener(cfg)
			if err != nil {
				t.Fatalf("bindCarrierListener: %v", err)
			}
			if ln == nil {
				t.Fatal("bindCarrierListener returned no listener")
			}
			defer ln.Close()

			// The port is held: a connection to it is accepted.
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("dial %s: %v", ln.Addr(), err)
			}
			_ = c.Close()
		})
	}
}

func TestBindCarrierListenerIgnoresOtherCarriers(t *testing.T) {
	for _, v := range []string{"", "tcp://127.0.0.1:0", "fs:/tmp/ccb-tunnel", "cmd:ssh login htc-ccb -carrier-stdio"} {
		cfg := proxyConfig(t, "CCB_CARRIER_LISTEN = "+v)
		ln, err := bindCarrierListener(cfg)
		if err != nil || ln != nil {
			t.Errorf("CCB_CARRIER_LISTEN = %q: got (%v, %v), want (nil, nil)", v, ln, err)
		}
	}
}

func TestBindCarrierListenerReportsAPortInUse(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	cfg := proxyConfig(t, "CCB_CARRIER_LISTEN = wss://"+held.Addr().String()+"/ccb/tunnel")
	ln, err := bindCarrierListener(cfg)
	if err == nil {
		ln.Close()
		t.Fatal("bindCarrierListener bound a port that is in use")
	}
	if !strings.Contains(err.Error(), "address already in use") {
		t.Errorf("error = %v, want address already in use", err)
	}
}
