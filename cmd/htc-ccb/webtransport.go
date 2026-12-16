package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/htcondor/golang-htcondor/config"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/bbockelm/golang-ccb/transport/wtcarrier"
)

// isWebTransport reports whether addr names a WebTransport next hop.
func isWebTransport(addr string) bool { return strings.HasPrefix(addr, wtcarrier.Scheme+"://") }

// dialsWebCarrier reports whether addr is a next hop reached with the
// WebSocket carrier's client settings: credential, CA file and proxy.
func dialsWebCarrier(addr string) bool { return isWSCarrier(addr) || isWebTransport(addr) }

// carrierListenHost is the host:port of a carrier listener on TLS, or "" for
// any other CCB_CARRIER_LISTEN.
func carrierListenHost(listen string) string {
	listen = strings.TrimSpace(listen)
	if !strings.HasPrefix(listen, "wss://") && !strings.HasPrefix(listen, "https://") {
		return ""
	}
	u, err := url.Parse(listen)
	if err != nil {
		return ""
	}
	return u.Host
}

// readWebTransport reads the WebTransport listener's settings.
func readWebTransport(cfg *config.Config, cc *carrierSettings) error {
	cc.webTransport = configBool(cfg, "CCB_CARRIER_WEBTRANSPORT", false)
	cc.maxStreams = configInt(cfg, "CCB_CARRIER_WEBTRANSPORT_MAX_STREAMS", 0)
	if isWebTransport(cc.listen) {
		return errors.New("CCB_CARRIER_LISTEN takes no wts:// address: set it to the wss:// one, and CCB_CARRIER_WEBTRANSPORT = TRUE")
	}
	if cc.webTransport && carrierListenHost(cc.listen) == "" {
		return fmt.Errorf("CCB_CARRIER_WEBTRANSPORT needs CCB_CARRIER_LISTEN to be a wss:// address, not %q", cc.listen)
	}
	return nil
}

// readCarrierFallback reads CCB_CARRIER_FALLBACK, whose meaning when unset
// depends on the next hop: a wts:// one falls back to the WebSocket, and a
// wss:// one to nothing.
func readCarrierFallback(cfg *config.Config, hops []string, cc *carrierSettings) error {
	switch v := strings.ToLower(strings.TrimSpace(configString(cfg, "CCB_CARRIER_FALLBACK", ""))); v {
	case "":
	case "none", "false", "no":
		cc.webTransportOnly = true
	case "https":
		cc.fallback = true
	case "wss":
		if !slices.ContainsFunc(hops, isWebTransport) {
			return errors.New(`CCB_CARRIER_FALLBACK = wss is for a wts:// next hop, and there is none`)
		}
	default:
		return fmt.Errorf("CCB_CARRIER_FALLBACK must be \"https\", \"wss\" or \"none\", not %q", v)
	}
	return nil
}

// bindWebTransport binds the UDP port of the WebTransport listener, the one of
// the TCP listener ln.
func bindWebTransport(cfg *config.Config, ln net.Listener) (net.PacketConn, error) {
	listen, _ := cfg.Get("CCB_CARRIER_LISTEN")
	if ln == nil || !configBool(cfg, "CCB_CARRIER_WEBTRANSPORT", false) || carrierListenHost(listen) == "" {
		return nil, nil
	}
	return net.ListenPacket("udp", ln.Addr().String())
}

// checkOnly makes -carrier-check-webtransport imply -carrier-check, which is
// what says that this run is a check and serves nothing.
func checkOnly(carrierCheck *bool, webTransport bool) {
	*carrierCheck = *carrierCheck || webTransport
}

// runCheck runs the check that was asked for.
func runCheck(srv *ccbserver.Server, webTransport bool) error {
	if webTransport {
		return checkWebTransport(srv)
	}
	return runCarrierCheck(srv)
}

// checkWebTransport implements -carrier-check-webtransport.
func checkWebTransport(srv *ccbserver.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), carrierCheckTimeout)
	defer cancel()
	results := srv.CheckWebTransport(ctx)
	if len(results) == 0 {
		return errors.New("-carrier-check-webtransport: no wss:// or wts:// next hop is configured")
	}
	var errs []error
	for _, res := range results {
		fmt.Print(res.String())
		if err := res.Err(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
