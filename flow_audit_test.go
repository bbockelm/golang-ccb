package ccbserver

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	htaudit "github.com/htcondor/golang-htcondor/audit"
)

// flowOrgs names AS64500's holder.
const flowOrgs = "# format:org_id|changed|org_name|country|source\nX|20200101|Example Networks|US|ARIN\n" +
	"# format:aut|changed|aut_name|org_id|opaque_id|source\n64500|20200101|EX|X||ARIN\n"

// flowASNs is a prefix-to-AS table in which host is AS64500's, and the
// documentation and link-local ranges have origins of their own.
func flowASNs(t *testing.T, host string) *ASNTable {
	t.Helper()
	return parseTable(t, host+"\t32\t64500\n"+
		"192.0.2.0\t24\t64501\n"+
		"169.254.0.0\t16\t64511\n")
}

// withFlowASNs loads flowASNs and flowOrgs into s.
func withFlowASNs(t *testing.T, s *Server) {
	t.Helper()
	orgs, err := ParseASNOrgTable("orgs", strings.NewReader(flowOrgs))
	if err != nil {
		t.Fatal(err)
	}
	s.limits.rep.orgs.Store(orgs)
}

// jobFlowTo relays one job's flow through local to dst, sends what, reads
// the echo, and ends the flow with a half-close.
func jobFlowTo(t *testing.T, local *Server, dst netip.AddrPort, what string) {
	t.Helper()
	a, far := tcpPair(t)
	near := a.(*net.TCPConn)
	done := make(chan error, 1)
	go func() {
		done <- local.JobNetwork().Relay(t.Context(), JobFlow{Network: "tcp", Dst: dst, UID: 1234, Label: "job"},
			func() (net.Conn, error) { return far, nil })
	}()
	_ = near.SetDeadline(time.Now().Add(20 * time.Second))
	send(t, near, what)
	wantRead(t, "the job", near, what)
	_ = near.CloseWrite()
	if n, err := io.Copy(io.Discard, near); n != 0 || err != nil {
		t.Errorf("after the echo: %d bytes, %v", n, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The exit's record of a job's flow names the AS of the address it dialed,
// when it has a prefix-to-AS table, and the record of the flow's close
// carries what crossed it under the same FlowID. Neither the AS nor a close
// record is at the broker that did not dial.
func TestAuditJobFlowDestination(t *testing.T) {
	host := nonLoopbackIPv4(t)
	dst := netip.MustParseAddrPort(echoServer(t, host))
	allow, err := ParseJobNetworks(host)
	if err != nil {
		t.Fatal(err)
	}
	for _, withTable := range []bool{true, false} {
		t.Run("table="+strconv.FormatBool(withTable), func(t *testing.T) {
			local, exit, localAudit, exitAudit := jobBrokers(t, func(c *Config) {
				c.VPNTargetAllowlist = allow
				if withTable {
					c.Limits.ASNTable = flowASNs(t, host)
				}
			})
			if withTable {
				withFlowASNs(t, exit)
			}
			jobFlowTo(t, local, dst, "hello")

			req, wantASNs := checkFlowRequest(t, exitAudit, dst, host, withTable)
			checkFlowClose(t, exitAudit, req, host, wantASNs)
			checkNoDestinationAtLocal(t, localAudit)
		})
	}
}

// checkFlowRequest waits for the exit's request record of a flow to dst and
// checks its destination fields and FlowID. It returns the record and the AS
// list the record should carry.
func checkFlowRequest(t *testing.T, exitAudit *fakeJournal, dst netip.AddrPort, host string, withTable bool) (htaudit.AppEvent, any) {
	t.Helper()
	var req htaudit.AppEvent
	waitFor(t, "the exit's request record", func() bool {
		for _, e := range exitAudit.of(recordRequest) {
			if detail(e, "Op") == OpProxyConnect && e.Subject == jobTarget("tcp", dst) {
				req = e
				return true
			}
		}
		return false
	})
	if req.Outcome != htaudit.OutcomeSuccess || detail(req, "DestinationAddress") != host {
		t.Errorf("request record = %+v", req)
	}
	if id, _ := detail(req, "FlowID").(string); len(id) != 16 {
		t.Errorf("FlowID = %q", id)
	}
	wantASNs, wantOrg := any(nil), any(nil)
	if withTable {
		wantASNs, wantOrg = []any{int64(64500)}, "AS64500 Example Networks (US)"
	}
	if got := detail(req, "DestinationASNs"); !reflect.DeepEqual(got, wantASNs) {
		t.Errorf("DestinationASNs = %#v, want %#v", got, wantASNs)
	}
	if got := detail(req, "DestinationOrg"); got != wantOrg {
		t.Errorf("DestinationOrg = %#v, want %#v", got, wantOrg)
	}
	return req, wantASNs
}

// checkFlowClose waits for the exit's close record of the flow req opened and
// checks that it matches req and counts the five bytes each way.
func checkFlowClose(t *testing.T, exitAudit *fakeJournal, req htaudit.AppEvent, host string, wantASNs any) {
	t.Helper()
	flows := waitEvents(t, exitAudit, recordFlow, 1)
	f := flows[0]
	if len(flows) != 1 || detail(f, "FlowID") != detail(req, "FlowID") || f.Subject != req.Subject || f.Actor != req.Actor ||
		f.Peer != req.Peer || detail(f, "Name") != detail(req, "Name") {
		t.Errorf("flow records = %+v\nfor request %+v", flows, req)
	}
	if f.Outcome != htaudit.OutcomeSuccess || f.Reason != flowClosedEOF || f.Error != "" {
		t.Errorf("flow closed: %s %s %q", f.Outcome, f.Reason, f.Error)
	}
	if detail(f, "BytesToTarget") != int64(5) || detail(f, "BytesToRequester") != int64(5) {
		t.Errorf("flow bytes: %v to the target, %v back", detail(f, "BytesToTarget"), detail(f, "BytesToRequester"))
	}
	if d, ok := detail(f, "Duration").(float64); !ok || d < 0 {
		t.Errorf("Duration = %#v", detail(f, "Duration"))
	}
	if !reflect.DeepEqual(detail(f, "DestinationASNs"), wantASNs) || detail(f, "DestinationAddress") != host {
		t.Errorf("flow record's destination = %v %v", detail(f, "DestinationAddress"), detail(f, "DestinationASNs"))
	}
}

// checkNoDestinationAtLocal checks that the broker that handed a flow on
// records it, but not where it was dialed, and no close.
func checkNoDestinationAtLocal(t *testing.T, localAudit *fakeJournal) {
	t.Helper()
	waitFor(t, "the local record", func() bool { return len(localAudit.of(recordRequest)) >= 1 })
	for _, e := range localAudit.of(recordRequest) {
		for _, k := range []string{"DestinationAddress", "DestinationASNs", "FlowID"} {
			if _, ok := e.Details[k]; ok {
				t.Errorf("the local broker's record has %s: %+v", k, e)
			}
		}
	}
	if n := len(localAudit.of(recordFlow)); n != 0 {
		t.Errorf("the local broker wrote %d close records", n)
	}
}

// A flow the exit refuses names the AS of the address refused, and has no
// FlowID and no close record.
func TestAuditJobFlowRefusedDestination(t *testing.T) {
	host := nonLoopbackIPv4(t)
	allow, err := ParseJobNetworks(host)
	if err != nil {
		t.Fatal(err)
	}
	local, exit, _, exitAudit := jobBrokers(t, func(c *Config) {
		c.VPNTargetAllowlist = allow
		c.Limits.ASNTable = flowASNs(t, host)
	})
	withFlowASNs(t, exit)
	for _, dst := range []string{"192.0.2.1:80", "[::ffff:192.0.2.1]:80"} {
		err := local.JobNetwork().Relay(t.Context(), JobFlow{Network: "tcp", Dst: netip.MustParseAddrPort(dst)},
			func() (net.Conn, error) { return nil, errors.New("accept called") })
		if err == nil || strings.Contains(err.Error(), "accept called") {
			t.Fatalf("flow to %s: %v", dst, err)
		}
	}
	var recs []htaudit.AppEvent
	waitFor(t, "the exit's records", func() bool {
		recs = recs[:0]
		for _, e := range exitAudit.of(recordRequest) {
			if detail(e, "Op") == OpProxyConnect && strings.HasPrefix(e.Subject, jobTargetTCP) {
				recs = append(recs, e)
			}
		}
		return len(recs) >= 2
	})
	for _, e := range recs {
		if e.Outcome != htaudit.OutcomeFailure || e.Reason != TraceUnreachable.String() ||
			detail(e, "DestinationAddress") != "192.0.2.1" ||
			!reflect.DeepEqual(detail(e, "DestinationASNs"), []any{int64(64501)}) {
			t.Errorf("refused flow's record = %+v", e)
		}
		if _, ok := e.Details["FlowID"]; ok {
			t.Errorf("a refused flow has a FlowID: %+v", e)
		}
		if _, ok := e.Details["DestinationOrg"]; ok {
			t.Errorf("DestinationOrg for an AS the table does not name: %+v", e)
		}
	}
	if n := len(exitAudit.of(recordFlow)); n != 0 {
		t.Errorf("%d close records for refused flows", n)
	}
}

// A broker that dials a job's flow itself, with no exit past it, records the
// destination's AS and the close as an exit does.
func TestAuditJobFlowDirect(t *testing.T) {
	host := nonLoopbackIPv4(t)
	dst := netip.MustParseAddrPort(echoServer(t, host))
	allow, err := ParseJobNetworks(host)
	if err != nil {
		t.Fatal(err)
	}
	_, srv, j := startAuditServer(t, AuditEvents{JobFlows: true}, func(c *Config) {
		c.OutboundProxy, c.VPNExit, c.VPNAuthorizer, c.VPNTargetAllowlist = true, true, anySender, allow
		c.Limits.ASNTable = flowASNs(t, host)
	})
	withFlowASNs(t, srv)
	jobFlowTo(t, srv, dst, "direct")
	req := waitEvents(t, j, recordRequest, 1)[0]
	f := waitEvents(t, j, recordFlow, 1)[0]
	if req.Actor != "uid 1234" || detail(req, "Op") != OpJobFlow || detail(req, "DestinationOrg") != "AS64500 Example Networks (US)" {
		t.Errorf("request record = %+v", req)
	}
	if detail(f, "FlowID") != detail(req, "FlowID") || f.Actor != "uid 1234" || detail(f, "Name") != "job" ||
		detail(f, "BytesToTarget") != int64(6) || detail(f, "BytesToRequester") != int64(6) {
		t.Errorf("flow record = %+v\nfor request %+v", f, req)
	}
}

// A job proxy's stream names the AS of the address its name resolved to,
// and its close, at the exit; one refused names the address refused.
func TestAuditJobProxyDestination(t *testing.T) {
	host := nonLoopbackIPv4(t)
	r := startProxyRig(t, rigOptions{exit: func(c *Config) { c.Limits.ASNTable = flowASNs(t, host) }})
	if r.host != host {
		t.Skipf("the rig chose %s, not %s", r.host, host)
	}
	withFlowASNs(t, r.exit)
	reg := r.register("submit.example#7.0#1700000000")
	_, port, _ := net.SplitHostPort(r.echo)

	c, err := r.socks(reg.Secret(), "echo.test:"+port)
	if err != nil {
		t.Fatal(err)
	}
	echoes(t, c, "over the proxy")
	_ = c.Close()

	name := jobProxyTarget("echo.test", mustPort(t, port))
	var req htaudit.AppEvent
	eventually(t, "the exit's request record", func() bool {
		for _, e := range r.exitAudit.of(recordRequest) {
			if e.Subject == name {
				req = e
				return true
			}
		}
		return false
	})
	if n, _ := detail(req, "Name").(string); !strings.Contains(n, "submit.example#7.0#1700000000") ||
		detail(req, "DestinationAddress") != host || !reflect.DeepEqual(detail(req, "DestinationASNs"), []any{int64(64500)}) ||
		detail(req, "DestinationOrg") != "AS64500 Example Networks (US)" {
		t.Errorf("request record = %+v", req)
	}
	var f htaudit.AppEvent
	eventually(t, "the stream's close record", func() bool {
		for _, e := range r.exitAudit.of(recordFlow) {
			if detail(e, "FlowID") == detail(req, "FlowID") {
				f = e
				return true
			}
		}
		return false
	})
	n := int64(len("over the proxy"))
	if f.Subject != name || detail(f, "Name") != detail(req, "Name") ||
		detail(f, "BytesToTarget") != n || detail(f, "BytesToRequester") != n || f.Reason == "" {
		t.Errorf("close record = %+v", f)
	}

	// Refused: the exit names the address it refused.
	if c, err := r.socks(reg.Secret(), "169.254.169.254:80"); err == nil {
		_ = c.Close()
		t.Fatal("a link-local address was let through")
	}
	eventually(t, "the refusal's record", func() bool {
		for _, e := range r.exitAudit.of(recordRequest) {
			if e.Subject == jobProxyTarget("169.254.169.254", 80) {
				req = e
				return true
			}
		}
		return false
	})
	if req.Outcome != htaudit.OutcomeFailure || detail(req, "DestinationAddress") != "169.254.169.254" ||
		!reflect.DeepEqual(detail(req, "DestinationASNs"), []any{int64(64511)}) || detail(req, "FlowID") != nil {
		t.Errorf("refusal's record = %+v", req)
	}
}

func mustPort(t *testing.T, s string) uint16 {
	t.Helper()
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return uint16(n)
}

func TestFlowCloseReason(t *testing.T) {
	for _, tc := range []struct {
		st   spliceStats
		want string
	}{
		{spliceStats{}, flowClosedEOF},
		{spliceStats{Err: errJobFlowCut, Side: "relay"}, flowClosedCut},
		{spliceStats{Err: io.ErrUnexpectedEOF, Side: sideToTarget}, flowClosedError},
		{spliceStats{Truncated: true, HalfOpen: true, Side: sideToTarget}, flowHalfOpen},
		{spliceStats{Truncated: true, Side: sideToTarget}, flowDrainExpiry},
	} {
		if got := flowCloseReason(tc.st); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.st, got, tc.want)
		}
	}
	// A close that was not clean is a failure, and says why.
	j := &fakeJournal{}
	a := &requestAudit{j: j, op: OpJobFlow, requested: "vpn+tcp://192.0.2.1:80", flowID: "0123456789abcdef",
		dst: netip.MustParseAddr("192.0.2.1")}
	a.recordClose(spliceStats{Err: errJobFlowCut, Side: "relay", ToTarget: 3, ToRequester: 4, Duration: 1500 * time.Millisecond})
	e := j.of(recordFlow)[0]
	if e.Outcome != htaudit.OutcomeFailure || e.Reason != flowClosedCut || !strings.Contains(e.Error, "cut short") ||
		detail(e, "Duration") != 1.5 || detail(e, "BytesToTarget") != int64(3) || detail(e, "BytesToRequester") != int64(4) ||
		detail(e, "FlowID") != "0123456789abcdef" || detail(e, "DestinationAddress") != "192.0.2.1" {
		t.Errorf("close record = %+v", e)
	}
	if _, ok := e.Details["DestinationASNs"]; ok {
		t.Errorf("DestinationASNs with no table: %+v", e)
	}
}
