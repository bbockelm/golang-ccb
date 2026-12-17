package ccbserver

import (
	"context"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
	"github.com/bbockelm/golang-ccb/transport/wtcarrier"
)

// probeWebTransport walks the stages of a wts:// carrier, and then those of
// the WebSocket it falls back to. A failure of one is a warning as long as the
// other works.
func (c *carrierClient) probeWebTransport(ctx context.Context) wscarrier.ProbeResult {
	stages := wtcarrier.Probe(ctx, c.wtDialConfig())
	if c.wt.next == nil {
		return wscarrier.ProbeResult{URL: c.ref.url, Route: "direct, over UDP", Stages: stages}
	}
	ws := c.probeHTTP(ctx)
	wtOK := (wscarrier.ProbeResult{Stages: stages}).OK()
	wsOK := ws.OK()
	res := wscarrier.ProbeResult{URL: c.ref.url, Route: ws.Route}
	for _, st := range stages {
		if wsOK {
			advice := "the tunnel will run over the WebSocket"
			if st.Advice != "" {
				advice = st.Advice + "; " + advice
			}
			st = asWarning(st, advice)
		}
		res.Append(st)
	}
	for _, st := range ws.Stages {
		if wtOK {
			st = asWarning(st, "matters only when UDP does not get through; WebTransport works")
		}
		res.Append(st)
	}
	return res
}

// CheckWebTransport reports whether a WebTransport carrier would get through
// to each of this broker's wss:// and wts:// carriers, whichever it is
// configured to use. It opens a connection to each and closes it.
func (s *Server) CheckWebTransport(ctx context.Context) []wscarrier.ProbeResult {
	var out []wscarrier.ProbeResult
	for _, cc := range s.hopCarriers {
		if !cc.ref.tls || (cc.ref.scheme != "ws" && cc.wt == nil) {
			continue
		}
		cfg := cc.wtDialConfig()
		cfg.URL = webTransportURL(cc.ref.url)
		out = append(out, wscarrier.ProbeResult{URL: cfg.URL, Route: "direct, over UDP", Stages: wtcarrier.Probe(ctx, cfg)})
	}
	return out
}
