package ccbserver

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/htcondor/cedar/ccb"
)

// withMsg returns the lines caught whose message is msg.
func (l *logCatcher) withMsg(msg string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for i, m := range l.msgs {
		if m == msg {
			out = append(out, l.lines[i])
		}
	}
	return out
}

// TestResultLogLimit: a window logs resultLogLines results and counts the
// rest, reports the count once when it ends, and the next window logs again.
func TestResultLogLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lc := &logCatcher{}
		l := &resultLog{log: slog.New(lc)}
		finish := func(n int, o TraceOutcome) {
			for range n {
				l.record(&requestTrace{op: OpRequest, res: RequestResult{Outcome: o}})
			}
		}
		check := func(when string, finished, omitted int) {
			t.Helper()
			synctest.Wait()
			if got := len(lc.withMsg("request finished")); got != finished {
				t.Errorf("%s: %d results logged, want %d", when, got, finished)
			}
			if got := len(lc.withMsg("request results omitted")); got != omitted {
				t.Errorf("%s: %d omission lines logged, want %d", when, got, omitted)
			}
		}

		finish(resultLogLines, TraceOK)
		time.Sleep(4 * time.Second)
		finish(5, TraceOK)
		finish(2, TraceTimeout)
		check("over the limit", resultLogLines, 0)

		time.Sleep(resultLogWindow - 4*time.Second - time.Millisecond)
		check("just before the window ends", resultLogLines, 0)
		time.Sleep(time.Millisecond)
		check("window ended", resultLogLines, 1)
		line := lc.withMsg("request results omitted")[0]
		if !strings.Contains(line, " omitted=7 ") || !strings.Contains(line, " omitted_not_ok=2 ") {
			t.Errorf("omission line = %q, want 7 omitted, 2 of them not ok", line)
		}

		finish(resultLogLines+1, TraceOK)
		check("second window", 2*resultLogLines, 1)
		time.Sleep(resultLogWindow)
		check("second window ended", 2*resultLogLines, 2)
		if line := lc.withMsg("request results omitted")[1]; !strings.Contains(line, " omitted=1 ") || !strings.Contains(line, " omitted_not_ok=0 ") {
			t.Errorf("second omission line = %q, want 1 omitted, none failed", line)
		}

		// A window that omits nothing ends without a line.
		finish(resultLogLines, TraceOK)
		time.Sleep(resultLogWindow)
		finish(resultLogLines, TraceOK)
		check("windows at the limit", 4*resultLogLines, 2)
	})
}

// TestResultLogOffBelowDebug: a logger that drops debug records gets neither
// results nor omission lines, and no timer is left running.
func TestResultLogOffBelowDebug(t *testing.T) {
	var b strings.Builder
	l := &resultLog{log: slog.New(slog.NewTextHandler(&b, &slog.HandlerOptions{Level: slog.LevelInfo}))}
	for range resultLogLines + 1 {
		l.record(&requestTrace{op: OpRequest})
	}
	if b.Len() != 0 || l.omitted != 0 {
		t.Errorf("logged %q and counted %d omitted, want nothing", b.String(), l.omitted)
	}
}

// TestResultLogLines checks the line each kind of request ends with, and that
// none of them carries the connect id.
func TestResultLogLines(t *testing.T) {
	const secret = "connect-id-secret"
	lc := &logCatcher{}
	_, addr := serveStats(t, Config{Logger: slog.New(lc), RequestTimeout: time.Second})
	contact, stopTgt := startEchoTarget(t, addr)
	defer stopTgt()
	_, id, _ := strings.Cut(contact, "#")

	// next waits for the nth result and checks what it holds.
	seen := 0
	next := func(what string, want, not []string) {
		t.Helper()
		seen++
		waitFor(t, "the result of "+what, func() bool { return len(lc.withMsg("request finished")) == seen })
		line := lc.withMsg("request finished")[seen-1] + " "
		for _, w := range append(want, " op="+OpRequest+" ", " remote=127.0.0.1:") {
			if !strings.Contains(line, w) {
				t.Errorf("%s: line %q lacks %q", what, line, w)
			}
		}
		for _, n := range not {
			if strings.Contains(line, n) {
				t.Errorf("%s: line %q has %q", what, line, n)
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := ccb.Dial(ctx, contactsFor(t, contact), ccb.DialOptions{
		Security: plaintextSec(), ListenAddr: "127.0.0.1:0", Timeout: 6 * time.Second,
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = conn.Close()
	next("a request the target completed",
		[]string{" outcome=ok ", " ccbid=" + id + " ", " mode=" + ModeStandard + " ", " target_result=connected ", " request="},
		[]string{" reason="})

	// Nothing listens on port 1, so the target's connect back fails.
	rawRequest(t, addr, map[string]any{
		ccb.AttrCCBID: id, ccb.AttrClaimID: secret, ccb.AttrMyAddress: "<127.0.0.1:1>",
	})
	next("a request the target failed",
		[]string{" outcome=target_failed ", " ccbid=" + id + " ", " target_result=failed ", " await=", " reason="}, nil)

	rawRequest(t, addr, map[string]any{
		ccb.AttrCCBID: "4242", ccb.AttrClaimID: secret, ccb.AttrMyAddress: "<127.0.0.1:1>",
	})
	next("a request for an unknown ccbid",
		[]string{" outcome=no_target ", " ccbid=4242 "}, []string{" request=", " target_result=", " await="})

	rawRequest(t, addr, map[string]any{
		ccb.AttrCCBID: "not-a-number", ccb.AttrClaimID: secret, ccb.AttrMyAddress: "<127.0.0.1:1>",
	})
	next("a malformed request",
		[]string{" outcome=bad_request ", " reason=" + auditBadCCBID + " "}, []string{" ccbid=", " target_result="})

	for _, line := range lc.withMsg("request finished") {
		if strings.Contains(line, secret) {
			t.Errorf("line %q carries the connect id", line)
		}
	}
}
