// Package proxytest provides an in-process HTTP CONNECT proxy and matching TLS
// material for tests that need to prove traffic crossed a proxy rather than
// going around it.
//
// It stands in for the site squid in the fast test tiers: it records every
// CONNECT it is asked for, so a test can assert the carrier actually used it,
// and it answers with whatever status its policy returns, which is how squid's
// ACL refusals (403 for an unapproved destination or a non-443 port, 407 for
// required authentication) are reproduced without a container.
//
// Proxy deliberately does not emulate squid's timeouts, TLS interception or
// logging; those need the real thing (see docs/E2E_SQUID_WS.md). HTTPProxy
// stands in for the proxies that read the HTTP they carry -- one that
// intercepts TLS, buffers responses, resets connections or forwards plain HTTP
// with no CONNECT -- which are what the HTTPS carrier exists to get through.
package proxytest

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"
)

// Proxy is an in-process CONNECT proxy.
type Proxy struct {
	ln    net.Listener
	allow func(hostport string) int
	// idle, when non-zero, closes an established tunnel after that long with no
	// bytes in either direction -- what squid's read_timeout does to a quiet
	// glidein, and the reason a carrier needs a keepalive at all.
	idle time.Duration

	mu       sync.Mutex
	connects []string
	auth     []string
}

// Start runs a proxy whose policy is allow: the HTTP status to answer a CONNECT
// for a given host:port with (http.StatusOK tunnels). A nil allow permits
// everything. The proxy is closed when the test ends.
func Start(t *testing.T, allow func(hostport string) int) *Proxy {
	t.Helper()
	if allow == nil {
		allow = func(string) int { return http.StatusOK }
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &Proxy{ln: ln, allow: allow}
	go p.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return p
}

// Deny is an allow function refusing every destination with code.
func Deny(code int) func(string) int { return func(string) int { return code } }

// StartWithIdleTimeout runs a proxy that closes an established tunnel after idle
// with no traffic, reproducing a site proxy's read_timeout.
func StartWithIdleTimeout(t *testing.T, idle time.Duration) *Proxy {
	t.Helper()
	p := Start(t, nil)
	p.idle = idle
	return p
}

func (p *Proxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *Proxy) handle(c net.Conn) {
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		_ = c.Close()
		return
	}
	if req.Method != http.MethodConnect {
		_, _ = c.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\n\r\n"))
		_ = c.Close()
		return
	}
	target := req.URL.Host
	p.mu.Lock()
	p.connects = append(p.connects, target)
	if a := req.Header.Get("Proxy-Authorization"); a != "" {
		p.auth = append(p.auth, a)
	}
	p.mu.Unlock()

	if code := p.allow(target); code != http.StatusOK {
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\n\r\n", code, http.StatusText(code))
		_ = c.Close()
		return
	}
	up, err := net.Dial("tcp", target)
	if err != nil {
		_, _ = c.Write([]byte("HTTP/1.1 503 Service Unavailable\r\n\r\n"))
		_ = c.Close()
		return
	}
	_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	if p.idle <= 0 {
		go func() { _, _ = io.Copy(up, br); _ = up.Close() }()
		go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
		return
	}
	// Refresh both deadlines on every byte seen in either direction, so the
	// tunnel dies only when it has genuinely been quiet for p.idle.
	var mu sync.Mutex
	touch := func() {
		mu.Lock()
		defer mu.Unlock()
		dl := time.Now().Add(p.idle)
		_ = c.SetDeadline(dl)
		_ = up.SetDeadline(dl)
	}
	touch()
	pump := func(dst io.Writer, src io.Reader) {
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				touch()
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
				touch()
			}
			if err != nil {
				break
			}
		}
		_ = c.Close()
		_ = up.Close()
	}
	go pump(up, br)
	go pump(c, up)
}

// URL is the proxy's address as an http:// URL.
func (p *Proxy) URL() string { return "http://" + p.ln.Addr().String() }

// Addr is the proxy's host:port.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// ProxyFunc returns this proxy in the form http.Transport.Proxy (and the
// carrier's Proxy knob) takes.
func (p *Proxy) ProxyFunc() func(*http.Request) (*url.URL, error) {
	u, _ := url.Parse(p.URL())
	return func(*http.Request) (*url.URL, error) { return u, nil }
}

// Connects lists the host:port of every CONNECT the proxy was asked for, in
// order. Asserting on its length is how a test proves the carrier used the
// proxy -- and used only one connection for the whole session.
func (p *Proxy) Connects() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.connects...)
}

// Authorizations lists every Proxy-Authorization header value received.
func (p *Proxy) Authorizations() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.auth...)
}

// SelfSignedTLS returns a server tls.Config holding a fresh self-signed
// certificate for 127.0.0.1 and a client tls.Config that trusts it. Calling it
// twice yields two unrelated CAs, which is how a TLS-intercepting proxy is
// emulated (the client trusts one, the endpoint presents the other).
func SelfSignedTLS(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0), // a test may run on synctest's clock
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return &tls.Config{Certificates: []tls.Certificate{tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}},
		&tls.Config{RootCAs: pool}
}

// HTTPOptions configures an HTTPProxy: a proxy that reads the HTTP inside the
// connections it carries, which is what puts it in the way of a carrier where a
// CONNECT tunnel is not.
type HTTPOptions struct {
	// InterceptTLS, when set, terminates every CONNECT with this server TLS
	// config -- a site CA's certificate, which the client must trust -- and
	// re-originates the requests inside to the real endpoint, as squid's
	// ssl_bump does. Without it a CONNECT is relayed untouched.
	InterceptTLS *tls.Config
	// UpstreamTLS is the client TLS config for re-originated requests: it must
	// trust the endpoint's certificate.
	UpstreamTLS *tls.Config
	// NoConnect refuses CONNECT with 405, leaving only absolute-URI forward
	// requests for http:// URLs: a plain-HTTP forward proxy.
	NoConnect bool
	// Buffer holds every response until it is complete before sending any of
	// it, as a content-scanning proxy does.
	Buffer bool
	// ResetEvery drops the client's connection on every Nth request it reads,
	// alternating between before forwarding it (the endpoint never sees it) and
	// after the endpoint has answered (the answer is lost).
	ResetEvery int
	// CutAfter answers 504 to any request the endpoint has not finished
	// answering within this long, as a load balancer's idle timeout does.
	CutAfter time.Duration
	// DropHeaders are request headers removed before forwarding, as a proxy
	// that passes only the headers it knows does.
	DropHeaders []string
}

// HTTPProxy is an in-process HTTP proxy that understands, and so can get in
// the way of, the HTTP it carries. Every request it reads is forwarded with
// its response streamed back (unless Buffer is set); requests asking for a
// protocol Upgrade are refused with 403, as an intercepting proxy that cannot
// relay a WebSocket does.
type HTTPProxy struct {
	ln      net.Listener
	opts    HTTPOptions
	srv     *http.Server
	inner   *http.Server
	innerLn *chanListener
	up      *http.Transport

	mu        sync.Mutex
	connects  []string
	requests  int
	resets    int
	upgrades  int
	forwarded int
	outage    bool
}

// StartHTTP runs an HTTPProxy with opts. It is closed when the test ends.
func StartHTTP(t *testing.T, opts HTTPOptions) *HTTPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &HTTPProxy{
		ln:      ln,
		opts:    opts,
		innerLn: newChanListener(ln.Addr()),
		up: &http.Transport{
			TLSClientConfig:     opts.UpstreamTLS,
			MaxIdleConnsPerHost: 8,
			// Never through another proxy, whatever the environment says.
			Proxy: nil,
		},
	}
	p.srv = &http.Server{Handler: http.HandlerFunc(p.serveOuter)}
	p.inner = &http.Server{Handler: http.HandlerFunc(p.serveInner)}
	go func() { _ = p.srv.Serve(ln) }()
	go func() { _ = p.inner.Serve(p.innerLn) }()
	t.Cleanup(func() {
		_ = p.srv.Close()
		_ = p.inner.Close()
		p.up.CloseIdleConnections()
	})
	return p
}

// URL is the proxy's address as an http:// URL.
func (p *HTTPProxy) URL() string { return "http://" + p.ln.Addr().String() }

// ProxyFunc returns this proxy in the form http.Transport.Proxy takes.
func (p *HTTPProxy) ProxyFunc() func(*http.Request) (*url.URL, error) {
	u, _ := url.Parse(p.URL())
	return func(*http.Request) (*url.URL, error) { return u, nil }
}

// SetOutage makes the proxy answer every request with 502 while on, as a
// proxy does when its upstream path is briefly down.
func (p *HTTPProxy) SetOutage(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.outage = on
}

// Connects lists the CONNECT targets the proxy was asked for.
func (p *HTTPProxy) Connects() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.connects...)
}

// Stats reports how many requests the proxy read, how many it forwarded, how
// many connections it reset, and how many upgrades it refused.
func (p *HTTPProxy) Stats() (requests, forwarded, resets, upgrades int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests, p.forwarded, p.resets, p.upgrades
}

func (p *HTTPProxy) serveOuter(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		// An absolute-URI forward request.
		if r.URL.Scheme != "http" || r.URL.Host == "" {
			http.Error(w, "not a proxy request", http.StatusBadRequest)
			return
		}
		p.forward(w, r, r.URL.Scheme, r.URL.Host)
		return
	}
	p.mu.Lock()
	p.connects = append(p.connects, r.Host)
	p.mu.Unlock()
	if p.opts.NoConnect {
		http.Error(w, "CONNECT not allowed", http.StatusMethodNotAllowed)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot hijack", http.StatusInternalServerError)
		return
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	var client net.Conn = &bufferedConn{Conn: c, r: brw.Reader}
	if p.opts.InterceptTLS == nil {
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			_ = c.Close()
			return
		}
		go func() { _, _ = io.Copy(up, client); _ = up.Close() }()
		go func() { _, _ = io.Copy(client, up); _ = client.Close() }()
		return
	}
	// The inner server must see a *tls.Conn to serve HTTPS on it; the target
	// is the Host of each request inside.
	p.innerLn.push(tls.Server(client, p.opts.InterceptTLS))
}

func (p *HTTPProxy) serveInner(w http.ResponseWriter, r *http.Request) {
	p.forward(w, r, "https", r.Host)
}

// forward sends r on to scheme://host and relays the answer, applying the
// proxy's policy on the way.
func (p *HTTPProxy) forward(w http.ResponseWriter, r *http.Request, scheme, host string) {
	p.mu.Lock()
	p.requests++
	n := p.requests
	outage := p.outage
	p.mu.Unlock()

	if r.Header.Get("Upgrade") != "" {
		p.mu.Lock()
		p.upgrades++
		p.mu.Unlock()
		http.Error(w, "protocol upgrades are not permitted by site policy", http.StatusForbidden)
		return
	}
	if outage {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	reset := p.opts.ResetEvery > 0 && n%p.opts.ResetEvery == 0
	resetBefore := reset && (n/p.opts.ResetEvery)%2 == 1
	if resetBefore {
		_, _ = io.Copy(io.Discard, r.Body)
		p.drop(w)
		return
	}

	ctx := r.Context()
	if p.opts.CutAfter > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, p.opts.CutAfter)
		defer cancel()
	}
	out := r.Clone(ctx)
	out.RequestURI = ""
	out.URL.Scheme = scheme
	out.URL.Host = host
	out.Host = host
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		out.Header.Del(h)
	}
	for _, h := range p.opts.DropHeaders {
		out.Header.Del(h)
	}
	resp, err := p.up.RoundTrip(out)
	if err != nil {
		if ctx.Err() != nil && r.Context().Err() == nil {
			http.Error(w, "upstream timed out", http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	p.mu.Lock()
	p.forwarded++
	p.mu.Unlock()

	if reset || p.opts.Buffer {
		body, err := io.ReadAll(resp.Body)
		if reset {
			p.drop(w)
			return
		}
		if err != nil {
			if ctx.Err() != nil && r.Context().Err() == nil {
				http.Error(w, "upstream timed out", http.StatusGatewayTimeout)
				return
			}
			http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
			return
		}
		copyHeader(w.Header(), resp.Header)
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			if err != io.EOF {
				// The endpoint's answer broke off: so does ours.
				p.drop(w)
			}
			return
		}
	}
}

// drop abandons the client's connection without an answer.
func (p *HTTPProxy) drop(w http.ResponseWriter) {
	p.mu.Lock()
	p.resets++
	p.mu.Unlock()
	if hj, ok := w.(http.Hijacker); ok {
		if c, _, err := hj.Hijack(); err == nil {
			// Reset the TCP connection itself, under any TLS, so the client
			// sees the abrupt end a real reset is.
			raw := c
			if tc, ok := raw.(*tls.Conn); ok {
				raw = tc.NetConn()
			}
			if bc, ok := raw.(*bufferedConn); ok {
				raw = bc.Conn
			}
			if tc, ok := raw.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = raw.Close()
			return
		}
	}
	panic(http.ErrAbortHandler)
}

func copyHeader(dst, src http.Header) {
	for k, vs := range src {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

// bufferedConn reads first from what the HTTP server had already buffered.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// chanListener is a net.Listener fed by push.
type chanListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, ch: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *chanListener) push(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.closed:
		_ = c.Close()
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }
