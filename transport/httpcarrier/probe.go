package httpcarrier

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bbockelm/golang-ccb/transport/frame"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// The HTTPS carrier's own health-check stages, after the transport stages it
// shares with the WebSocket carrier (wscarrier.ProbePath).
const (
	// StageSession is the SYN: did the broker open a session, and accept the
	// token?
	StageSession wscarrier.Stage = "session"
	// StageStreaming is one held poll, timed: does the path pass a response
	// through as it is written, or hold it until it is complete? A buffering
	// path is reported as a warning: the carrier works over it, with more
	// latency.
	StageStreaming wscarrier.Stage = "streaming"
)

// probeHold is the hold time of the streaming stage's poll: long enough that a
// buffering path is unmistakable, short enough to keep the check quick.
const probeHold = 3 * time.Second

// Probe checks, stage by stage, whether cfg could establish a carrier: the
// transport stages, then StageSession and StageStreaming.
func Probe(ctx context.Context, cfg DialConfig) wscarrier.ProbeResult {
	proxyURL, err := cfg.ResolvedProxy()
	if err != nil {
		res := wscarrier.ProbeResult{URL: cfg.URL, Route: "unresolved"}
		res.Append(wscarrier.StageResult{Stage: wscarrier.StageReachable, Err: err})
		return res
	}
	res := wscarrier.ProbePath(ctx, cfg.URL, proxyURL, cfg.TLS, cfg.HandshakeTimeout)
	if !res.OK() {
		return res
	}
	for _, st := range ProbeSession(ctx, cfg) {
		res.Append(st)
	}
	return res
}

// ProbeSession runs StageSession and StageStreaming against cfg.URL, opening
// a session and closing it again. The streaming stage is skipped when no
// session opened.
func ProbeSession(ctx context.Context, cfg DialConfig) []wscarrier.StageResult {
	cfg = resolveDial(cfg)
	if _, err := cfg.ResolvedProxy(); err != nil {
		return []wscarrier.StageResult{{Stage: StageSession, Err: err}}
	}
	hc, tr := httpClient(cfg)
	if tr != nil {
		defer tr.CloseIdleConnections()
	}

	start := time.Now()
	st := wscarrier.StageResult{Stage: StageSession}
	syn, err := openSession(ctx, cfg, hc)
	st.Elapsed = time.Since(start)
	if err != nil {
		st.Err = err
		st.Advice = sessionAdvice(err)
		return []wscarrier.StageResult{st, {Stage: StageStreaming, Skipped: true, Detail: "no session"}}
	}
	st.Detail = "session opened"
	if !cfg.Unauthenticated {
		st.Detail += " and the token accepted"
	}
	sessURL := strings.TrimSuffix(cfg.URL, "/") + "/" + syn.sessionID()
	defer endProbeSession(hc, sessURL, syn.sessionKey())

	return []wscarrier.StageResult{st, probeStreaming(ctx, cfg, hc, sessURL, syn.sessionKey())}
}

func probeStreaming(ctx context.Context, cfg DialConfig, hc *http.Client, sessURL, key string) wscarrier.StageResult {
	st := wscarrier.StageResult{Stage: StageStreaming}
	body := pollParams{hold: probeHold, ack: ackParams{limit: uint64(cfg.Window)}}.frame(false).AppendTo(nil)
	pctx, cancel := context.WithTimeout(ctx, probeHold+30*time.Second)
	defer cancel()
	start := time.Now()
	req, err := newRequest(pctx, sessURL, key, body)
	if err != nil {
		st.Err = err
		return st
	}
	resp, err := hc.Do(req)
	if err != nil {
		st.Elapsed = time.Since(start)
		st.Err = err
		st.Advice = "the session opened but a held poll did not come back; something in the path may cut requests that wait for an answer"
		return st
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get(wscarrier.MarkerHeader) != "1" {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		st.Elapsed = time.Since(start)
		st.Err = statusError(sessURL, resp, b)
		return st
	}
	r := frame.NewReader(resp.Body)
	if _, err := r.Next(); err != nil {
		st.Elapsed = time.Since(start)
		st.Err = fmt.Errorf("reading the poll response: %w", err)
		return st
	}
	firstAfter := time.Since(start)
	if firstAfter < cfg.bufferDetectMin {
		st.Elapsed = firstAfter
		st.Detail = fmt.Sprintf("responses stream through the path (first byte after %s)", firstAfter.Round(time.Millisecond))
		return st // closing the body ends the poll at the broker
	}
	for {
		if _, err := r.Next(); err != nil {
			if !errors.Is(err, io.EOF) {
				st.Elapsed = time.Since(start)
				st.Err = fmt.Errorf("reading the poll response: %w", err)
				return st
			}
			break
		}
	}
	st.Elapsed = time.Since(start)
	st.Warning = true
	st.Detail = fmt.Sprintf("the path buffers responses: the first byte arrived only when the response ended, after %s", firstAfter.Round(time.Millisecond))
	st.Advice = "the carrier works over this path, polling in buffered mode with one round trip per burst of data; something between this node and the broker (often a content-scanning proxy) holds each response until it is complete"
	return st
}

// endProbeSession sends a FIN so the broker ends the session at once.
func endProbeSession(hc *http.Client, sessURL, key string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := newRequest(ctx, sessURL, key, (&frame.Frame{Type: frame.FIN}).AppendTo(nil))
	if err != nil {
		return
	}
	if resp, err := hc.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}
}

func sessionAdvice(err error) string {
	var se *StatusError
	if errors.As(err, &se) {
		switch {
		case se.Redirect():
			return fmt.Sprintf("the request was redirected to %q, and the carrier does not follow redirects: if the broker moved, set the next hop to its new URL; if something in the path redirects every request (a captive portal or a proxy login page), the site must let this destination through", se.Location)
		case se.FromBroker && se.StatusCode == http.StatusUnauthorized:
			return "the broker rejected the bearer token; check CCB_CARRIER_TOKEN (or token discovery) and that the broker trusts its issuer"
		case se.FromBroker && se.StatusCode == http.StatusServiceUnavailable:
			return "the broker is at its carrier session limit (CCB_CARRIER_MAX_SESSIONS / CCB_CARRIER_MAX_PER_SOURCE)"
		case se.FromBroker:
			return "the broker refused the session"
		case se.StatusCode == http.StatusNotFound || se.StatusCode == http.StatusMethodNotAllowed:
			return "something answered that is not an htc-ccb carrier listener: check the path in the URL against CCB_CARRIER_LISTEN, and that the broker is new enough to serve the HTTPS carrier"
		default:
			return "something between this node and the broker refused the request; a site proxy's own error page is the usual cause"
		}
	}
	return "the request to open a session failed before an answer arrived"
}
