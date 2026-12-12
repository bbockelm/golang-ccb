package ccbserver

import (
	"context"

	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// probeHTTP walks the stages of a carrier reached over HTTP. An https:// (or
// http://) carrier runs the HTTPS carrier's own stages. A WebSocket carrier
// runs its upgrade and then the HTTPS carrier's session and streaming stages
// against the same endpoint, so one run says whether CCB_CARRIER_FALLBACK
// would help:
//
//   - The upgrade works: the HTTPS stages are informational, and a failure
//     among them is only a warning.
//   - The upgrade fails in the path (wscarrier.FailedInPath, the same test the
//     fallback applies), the HTTPS carrier works, and fallback is on: the
//     upgrade failure becomes a warning, since the carrier will fall back and
//     work.
//   - Otherwise the upgrade failure stands, with advice naming the HTTPS
//     carrier when it failed in the path and the HTTPS carrier would work.
func (c *carrierClient) probeHTTP(ctx context.Context) wscarrier.ProbeResult {
	if c.ref.scheme == "https" {
		return httpcarrier.Probe(ctx, c.httpDialConfig(c.ref.url))
	}
	res := wscarrier.Probe(ctx, c.wsDialConfig())
	upgrade := -1
	for i, st := range res.Stages {
		if st.Err != nil && st.Stage != wscarrier.StageUpgrade {
			return res // the path itself is broken; HTTPS would fare no better
		}
		if st.Stage == wscarrier.StageUpgrade {
			upgrade = i
		}
	}
	if upgrade < 0 {
		return res
	}
	wsOK := res.Stages[upgrade].Err == nil
	inPath := !wsOK && wscarrier.FailedInPath(res.Stages[upgrade].Err)
	poll := httpcarrier.ProbeSession(ctx, c.httpDialConfig(pollURL(c.ref.url)))
	pollOK := len(poll) > 0 && poll[0].Err == nil

	switch {
	case wsOK:
		for i := range poll {
			poll[i] = asWarning(poll[i], "matters only with CCB_CARRIER_FALLBACK = https; the WebSocket carrier works")
		}
	case pollOK && inPath && c.fallback:
		res.Stages[upgrade] = asWarning(res.Stages[upgrade], "CCB_CARRIER_FALLBACK = https is set and the HTTPS carrier works, so the tunnel will run over HTTPS requests")
	case pollOK && inPath:
		res.Stages[upgrade].Advice += "; the HTTPS carrier works on this path: set CCB_CARRIER_FALLBACK = https, or use an https:// next hop"
	}
	for _, st := range poll {
		res.Append(st)
	}
	return res
}

// asWarning turns a failed stage into a warning carrying the failure in its
// detail, and a passing one into itself.
func asWarning(st wscarrier.StageResult, advice string) wscarrier.StageResult {
	if st.Err == nil {
		return st
	}
	st.Warning = true
	st.Detail = st.Err.Error()
	st.Err = nil
	st.Advice = advice
	return st
}
