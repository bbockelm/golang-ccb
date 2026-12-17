//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// broker stands in for htc-ccb's end of the VPN socket.
type broker struct {
	path   string
	refuse atomic.Pointer[string]
	hellos chan vpnwire.Hello

	l     *net.UnixListener
	mu    sync.Mutex
	conns []net.Conn
}

func startBroker(t *testing.T, path string) *broker {
	t.Helper()
	b := &broker{path: path, hellos: make(chan vpnwire.Hello, 100)}
	b.listen(t)
	t.Cleanup(b.stop)
	return b
}

func (b *broker) listen(t *testing.T) {
	t.Helper()
	var err error
	if b.l, err = net.ListenUnix("unix", &net.UnixAddr{Name: b.path, Net: "unix"}); err != nil {
		t.Fatal(err)
	}
	l := b.l
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			h, fd, err := vpnwire.ReadHello(c)
			if err != nil {
				_ = c.Close()
				continue
			}
			_ = unix.Close(fd)
			plan, err := h.Plan()
			if err != nil {
				plan.Error = err.Error()
			}
			if why := b.refuse.Load(); why != nil {
				plan = vpnwire.Plan{Error: *why}
			}
			_ = vpnwire.Answer(c, plan)
			b.mu.Lock()
			b.conns = append(b.conns, c)
			b.mu.Unlock()
			b.hellos <- h
		}
	}()
}

// stop closes the socket and ends every session.
func (b *broker) stop() {
	_ = b.l.Close()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range b.conns {
		_ = c.Close()
	}
	b.conns = nil
}

// ended waits for the client of the last session to close it.
func (b *broker) ended(t *testing.T) {
	t.Helper()
	b.mu.Lock()
	c := b.conns[len(b.conns)-1]
	b.mu.Unlock()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF { //nolint:errorlint // closed by its client
		t.Errorf("the session is still open: %v", err)
	}
}

// fakeTun is an interface only in name.
type fakeTun struct {
	f      *os.File
	name   string
	mtu    int
	lost   atomic.Bool
	closed atomic.Bool
}

func (f *fakeTun) fd() int              { return int(f.f.Fd()) }
func (f *fakeTun) setMTU(mtu int) error { f.mtu = mtu; return nil }
func (f *fakeTun) gone() bool           { return f.lost.Load() }
func (f *fakeTun) Close() error         { f.closed.Store(true); return f.f.Close() }

type pluginTest struct {
	t    *testing.T
	d    *driver
	b    *broker
	h    http.Handler
	mu   sync.Mutex
	tuns []*fakeTun
}

func startPlugin(t *testing.T) *pluginTest {
	t.Helper()
	dir, err := os.MkdirTemp("", "vpn") // short enough for a unix socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p := &pluginTest{t: t, b: startBroker(t, filepath.Join(dir, "s"))}
	p.d = newDriver(p.b.path, slog.New(slog.DiscardHandler))
	p.d.makeTun = func(name string) (tunnel, error) {
		f, err := os.Open(os.DevNull)
		if err != nil {
			return nil, err
		}
		tn := &fakeTun{f: f, name: name}
		p.mu.Lock()
		defer p.mu.Unlock()
		p.tuns = append(p.tuns, tn)
		return tn, nil
	}
	p.h = p.d.handler()
	t.Cleanup(func() {
		for _, ep := range p.d.take(func(*endpoint) bool { return true }) {
			ep.conn.close()
		}
	})
	return p
}

// call makes one of Docker's calls, and returns the reply and its Err.
func (p *pluginTest) call(method, body string) (reply, failure string) {
	p.t.Helper()
	w := httptest.NewRecorder()
	p.h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/"+method, strings.NewReader(body)))
	var r struct{ Err string }
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil || w.Code != http.StatusOK {
		p.t.Fatalf("%s: %d %s", method, w.Code, w.Body)
	}
	return strings.TrimSpace(w.Body.String()), r.Err
}

func (p *pluginTest) must(method, body, want string) {
	p.t.Helper()
	got, failure := p.call(method, body)
	var a, b bytes.Buffer
	_ = json.Compact(&a, []byte(want))
	_ = json.Compact(&b, []byte(got))
	if failure != "" || a.String() != b.String() {
		p.t.Errorf("%s: %s, want %s", method, got, want)
	}
}

const (
	endpoint1 = `"NetworkID":"0123456789abcdef","EndpointID":"fedcba9876543210"`
	createEP1 = `{` + endpoint1 + `,"Interface":{"Address":"10.99.0.7/24"},"Options":{"com.docker.network.portmap":[],"com.docker.network.endpoint.dnsservers":["10.99.0.1"]}}`
	joined    = `{"DisableGatewayService":true,"Gateway":"10.99.0.1","InterfaceName":{"DstPrefix":"condor","SrcName":"ccbfedcba98"}}`
)

func TestPluginLifecycle(t *testing.T) {
	p := startPlugin(t)
	p.must("Plugin.Activate", "", `{"Implements":["NetworkDriver"]}`)
	p.must("NetworkDriver.GetCapabilities", "", `{"ConnectivityScope":"local","Scope":"local"}`)
	p.must("NetworkDriver.CreateNetwork", `{"NetworkID":"0123456789abcdef","Options":{},
		"IPv4Data":[{"AddressSpace":"x","Pool":"10.99.0.0/24","Gateway":"10.99.0.1/24"}],"IPv6Data":[]}`, `{}`)
	p.must("NetworkDriver.CreateEndpoint", createEP1, `{"Interface":{}}`)
	p.must("NetworkDriver.Join", `{`+endpoint1+`,"SandboxKey":"/var/run/docker/netns/x"}`, joined)

	h := <-p.b.hellos
	if h.Address.String() != "10.99.0.7/24" || h.Gateway.String() != "10.99.0.1" ||
		h.Label != "docker network 0123456789ab endpoint fedcba987654" {
		t.Errorf("hello = %+v", h)
	}
	if tn := p.tuns[0]; tn.name != "ccbfedcba98" || tn.mtu != vpnwire.MTU {
		t.Errorf("interface %s has MTU %d", tn.name, tn.mtu)
	}
	if _, failure := p.call("NetworkDriver.Join", `{`+endpoint1+`}`); failure == "" {
		t.Error("an endpoint joined twice")
	}
	p.must("NetworkDriver.EndpointOperInfo", `{`+endpoint1+`}`, `{"Value":{}}`)
	p.must("NetworkDriver.ProgramExternalConnectivity", `{`+endpoint1+`,"Options":{}}`, `{}`)
	p.must("NetworkDriver.RevokeExternalConnectivity", `{`+endpoint1+`}`, `{}`)

	p.must("NetworkDriver.Leave", `{`+endpoint1+`}`, `{}`)
	p.b.ended(t)
	if !p.tuns[0].closed.Load() {
		t.Error("the interface outlived Leave")
	}
	p.must("NetworkDriver.DeleteEndpoint", `{`+endpoint1+`}`, `{}`)
	p.must("NetworkDriver.DeleteNetwork", `{"NetworkID":"0123456789abcdef"}`, `{}`)
}

// After a restart the plugin knows no networks and no endpoints. Docker's
// networks go on working, and what Docker ends is ended.
func TestPluginRestarted(t *testing.T) {
	p := startPlugin(t)
	for _, m := range []string{"Leave", "DeleteEndpoint", "DeleteNetwork"} {
		p.must("NetworkDriver."+m, `{"NetworkID":"gone","EndpointID":"gone"}`, `{}`)
	}
	if _, failure := p.call("NetworkDriver.Join", `{`+endpoint1+`}`); !strings.Contains(failure, "not waiting to join") {
		t.Errorf("Join of an unknown endpoint: %q", failure)
	}
	p.must("NetworkDriver.CreateEndpoint", createEP1, `{"Interface":{}}`)
	p.must("NetworkDriver.Join", `{`+endpoint1+`}`, joined)
}

// Join fails, and leaves nothing, when there is no broker or it has no room.
func TestPluginJoinFails(t *testing.T) {
	p := startPlugin(t)
	p.d.after = func(time.Duration) <-chan time.Time {
		t.Error("Join waited")
		return time.After(0)
	}
	full := "256 VPN sessions are open"
	p.b.refuse.Store(&full)
	p.must("NetworkDriver.CreateEndpoint", createEP1, `{"Interface":{}}`)
	if _, failure := p.call("NetworkDriver.Join", `{`+endpoint1+`}`); !strings.Contains(failure, full) {
		t.Errorf("Join with a broker that refuses: %q", failure)
	}
	p.b.stop()
	p.d.joinWait = 0 // as if it had waited
	if _, failure := p.call("NetworkDriver.Join", `{`+endpoint1+`}`); !strings.Contains(failure, "not serving") {
		t.Errorf("Join with no broker: %q", failure)
	}
	for _, tn := range p.tuns {
		if !tn.closed.Load() {
			t.Error("a failed Join left its interface")
		}
	}
	p.must("NetworkDriver.DeleteEndpoint", `{`+endpoint1+`}`, `{}`)
}

// Join waits for a broker that is not serving yet, as when Docker starts the
// broker's container and a job's at once.
func TestPluginJoinWaitsForBroker(t *testing.T) {
	p := startPlugin(t)
	waits := make(chan time.Duration, 1)
	goOn := make(chan time.Time)
	p.d.after = func(d time.Duration) <-chan time.Time {
		waits <- d
		return goOn
	}
	p.b.stop()
	_ = os.Remove(p.b.path)
	p.must("NetworkDriver.CreateEndpoint", createEP1, `{"Interface":{}}`)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		p.h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/NetworkDriver.Join", strings.NewReader(`{`+endpoint1+`}`)))
		done <- w
	}()
	select {
	case d := <-waits:
		if d != reconnectMin {
			t.Errorf("waited %v first, want %v", d, reconnectMin)
		}
	case w := <-done:
		t.Fatalf("Join did not wait: %s", w.Body)
	case <-time.After(time.Minute):
		t.Fatal("Join neither waited nor ended")
	}
	p.b.listen(t)
	goOn <- time.Time{}
	select {
	case w := <-done:
		var got, want bytes.Buffer
		_ = json.Compact(&got, w.Body.Bytes())
		_ = json.Compact(&want, []byte(joined))
		if got.String() != want.String() {
			t.Errorf("Join: %s, want %s", got.String(), want.String())
		}
	case <-time.After(time.Minute):
		t.Fatal("Join did not end once the broker was serving")
	}
	<-p.b.hellos
	p.must("NetworkDriver.Leave", `{`+endpoint1+`}`, `{}`)
	p.b.ended(t)
}

// When the broker goes away and another comes, the same interface is offered
// to it with the same addresses.
func TestPluginReconnects(t *testing.T) {
	p := startPlugin(t)
	p.must("NetworkDriver.CreateEndpoint", createEP1, `{"Interface":{}}`)
	p.must("NetworkDriver.Join", `{`+endpoint1+`}`, joined)
	first := <-p.b.hellos
	p.b.stop()
	_ = os.Remove(p.b.path)
	p.b.listen(t)
	select {
	case again := <-p.b.hellos:
		if again != first {
			t.Errorf("hello = %+v, want %+v", again, first)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the interface was not offered again")
	}
	p.mu.Lock()
	n, closed := len(p.tuns), p.tuns[0].closed.Load()
	p.mu.Unlock()
	if n != 1 || closed {
		t.Errorf("%d interfaces made, the first closed: %v", n, closed)
	}
	p.must("NetworkDriver.Leave", `{`+endpoint1+`}`, `{}`)
	p.b.ended(t)
}

// A container that leaves while the broker is away does not wait for it.
func TestPluginLeavesWhileReconnecting(t *testing.T) {
	p := startPlugin(t)
	p.must("NetworkDriver.CreateEndpoint", createEP1, `{"Interface":{}}`)
	p.must("NetworkDriver.Join", `{`+endpoint1+`}`, joined)
	p.b.stop()
	p.must("NetworkDriver.Leave", `{`+endpoint1+`}`, `{}`)
	if !p.tuns[0].closed.Load() {
		t.Error("the interface outlived Leave")
	}
}

func TestPluginSweep(t *testing.T) {
	p := startPlugin(t)
	p.must("NetworkDriver.CreateEndpoint", createEP1, `{"Interface":{}}`)
	p.must("NetworkDriver.Join", `{`+endpoint1+`}`, joined)
	<-p.b.hellos
	p.d.sweep()
	if p.tuns[0].closed.Load() {
		t.Error("swept a live interface")
	}
	p.tuns[0].lost.Store(true)
	p.d.sweep()
	p.b.ended(t)
	if len(p.d.endpoints) != 0 {
		t.Error("the endpoint of a container that is gone is still there")
	}
}

func TestPluginRefusals(t *testing.T) {
	p := startPlugin(t)
	for _, tc := range []struct{ method, body, want string }{
		{"CreateNetwork", `{"IPv4Data":[{"Pool":"10.99.0.0/24","Gateway":"10.99.0.254/24"}]}`, "must be the subnet's first address"},
		{"CreateNetwork", `{"IPv4Data":[{"Pool":"10.99.0.0/24"},{"Pool":"10.98.0.0/24"}]}`, "one IPv4 subnet"},
		{"CreateNetwork", `{"IPv4Data":[]}`, "one IPv4 subnet"},
		{"CreateNetwork", `{"IPv4Data":[{"Pool":"10.99.0.0/31"}]}`, "with room for"},
		{"CreateNetwork", `{"IPv4Data":[{"Pool":"10.99.0.0/24"}],"IPv6Data":[{"Pool":"fd00::/64"}]}`, "IPv4 only"},
		{"CreateNetwork", `nonsense`, "unreadable"},
		{"CreateEndpoint", `{` + endpoint1 + `,"Interface":{"Address":""}}`, "not an IPv4 address"},
		{"CreateEndpoint", `{` + endpoint1 + `,"Interface":{"Address":"10.99.0.7/24"},"Options":{"com.docker.network.portmap":[{"Proto":6,"Port":80}]}}`, "ports cannot be published"},
		{"CreateEndpoint", `{` + endpoint1 + `,"Interface":{"Address":"10.99.0.7/24"},"Options":{}}`, "use --dns 10.99.0.1"},
		{"CreateEndpoint", `{` + endpoint1 + `,"Interface":{"Address":"10.99.0.7/24"},"Options":{"com.docker.network.endpoint.dnsservers":["127.0.0.53"]}}`, "use --dns 10.99.0.1"},
		{"ProgramExternalConnectivity", `{` + endpoint1 + `,"Options":{"com.docker.network.portmap":[{"Proto":6,"Port":80}]}}`, "ports cannot be published"},
	} {
		if _, failure := p.call("NetworkDriver."+tc.method, tc.body); !strings.Contains(failure, tc.want) {
			t.Errorf("%s %s: %q, want %q", tc.method, tc.body, failure, tc.want)
		}
	}
}

func TestPluginSocket(t *testing.T) {
	p := startPlugin(t)
	path := filepath.Join(filepath.Dir(p.b.path), "p")
	l, err := listenPlugin(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the socket's mode is %v, %v", st.Mode(), err)
	}
	if _, err := listenPlugin(path); err == nil {
		t.Fatal("took the socket of a plugin that is running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.d.serve(ctx, l) }()
	docker := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("unix", path)
	}}}
	resp, err := docker.Post("http://plugin/Plugin.Activate", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	p.must("NetworkDriver.CreateEndpoint", createEP1, `{"Interface":{}}`)
	p.must("NetworkDriver.Join", `{`+endpoint1+`}`, joined)
	<-p.b.hellos

	// Stopping ends the sessions.
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	p.b.ended(t)

	// A socket left by a plugin that was killed is replaced.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if l, err = listenPlugin(path); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"nonsense"}, {"exec"}, {"exec", "--"}, {"plugin", "extra"}, {"exec", "-nonsense", "true"}, {"exec-child"}} {
		if got := run(args); got != exitFailed {
			t.Errorf("run(%q) = %d, want %d", args, got, exitFailed)
		}
	}
}
