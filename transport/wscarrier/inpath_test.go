package wscarrier

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/bbockelm/golang-ccb/internal/proxytest"
)

// FailedInPath is what decides whether a carrier may fall back to another way
// of reaching the same broker, so it must tell the broker's own refusal (final)
// from an intermediary's (worth another route).
func TestFailedInPathTellsTheBrokerFromTheProxy(t *testing.T) {
	serverTLS, clientTLS := selfSignedTLS(t)
	ln := startWS(t, serverTLS)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The broker refuses the token: final.
	_, err := Dial(ctx, DialConfig{URL: wsURL(ln, true), Token: "wrong", TLS: clientTLS, Proxy: NoProxy})
	if err == nil {
		t.Fatal("a wrong token was accepted")
	}
	var de *DialError
	if !errors.As(err, &de) || de.StatusCode != http.StatusUnauthorized || !de.FromBroker {
		t.Fatalf("a broker's 401: %#v, want a DialError marked as the broker's", err)
	}
	if FailedInPath(err) {
		t.Error("the broker's own refusal was counted as a failure in the path")
	}

	// An intercepting proxy refuses the upgrade: in the path.
	siteServer, siteClient := proxytest.SelfSignedTLS(t)
	proxy := proxytest.StartHTTP(t, proxytest.HTTPOptions{InterceptTLS: siteServer, UpstreamTLS: clientTLS})
	_, err = Dial(ctx, DialConfig{URL: wsURL(ln, true), Token: "letmein", TLS: siteClient, Proxy: proxy.ProxyFunc()})
	if err == nil {
		t.Fatal("the upgrade crossed a proxy that refuses upgrades")
	}
	if !FailedInPath(err) {
		t.Errorf("a proxy's refusal was not counted as a failure in the path: %v", err)
	}

	// A plain unreachable endpoint is neither: no other carrier would do better.
	_, err = Dial(ctx, DialConfig{URL: "wss://127.0.0.1:1/ccb/tunnel", TLS: clientTLS, Proxy: NoProxy, Token: "x"})
	if err == nil || FailedInPath(err) {
		t.Errorf("an unreachable endpoint: %v, FailedInPath=%v; want an error that is not in the path", err, FailedInPath(err))
	}
}

// Every listener response carries the marker, the 101 included.
func TestListenerMarksItsResponses(t *testing.T) {
	_, base := listenLocal(t, ListenConfig{Verify: goodTokenVerifier})
	resp, err := http.Get("http" + base[len("ws"):])
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.Header.Get(MarkerHeader) != "1" {
		t.Fatalf("a %d from the listener carried no %s header", resp.StatusCode, MarkerHeader)
	}
}
