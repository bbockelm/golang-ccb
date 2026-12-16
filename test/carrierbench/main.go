// Command carrierbench measures a carrier transport: the throughput of bulk
// flows, what they cost, and how long a small request and its answer take on
// a flow of their own meanwhile. carrierbench.sh runs it over a network made
// for the purpose, or between two machines.
//
//	carrierbench server PORT,WINDOW[,CONGESTION]...
//	carrierbench client -connect ADDR -carrier ws|ws2|wt [-window BYTES] -up N -down N ...
//	carrierbench report FILE...
//
// It measures the transports as the broker runs them, without the broker: the
// WebSocket with yamux over it, and WebTransport with its own streams. ws2 is
// two WebSockets, one for the bulk flows and one for the rest.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
	"github.com/bbockelm/golang-ccb/transport/wtcarrier"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: carrierbench server|client|report ...")
	}
	var err error
	switch os.Args[1] {
	case "server":
		err = server(os.Args[2:])
	case "client":
		err = client(os.Args[2:])
	case "report":
		err = report(os.Stdout, os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

// What a flow is for: its first byte.
const (
	flowUp      = 'U' // the client sends, the server discards
	flowDown    = 'D' // the server sends
	flowRequest = 'R' // each message is sent back
	flowUsage   = 'C' // answers each byte with the server's usage
)

const (
	path        = wscarrier.DefaultPath
	requestSize = 128
	chunk       = 32 << 10 // what a relay copies at once
)

// What a usage flow's byte asks for.
const (
	usageBegin = 1 // forget the peak so far
	usageEnd   = 0
)

// usage is what a process has used.
type usage struct {
	CPU float64 `json:"cpu"` // seconds, user and system
	RSS int64   `json:"rss"` // the most it has held since resetPeak, in bytes
	// Of a server: what the bulk flows have delivered to it, and when this
	// was read, in seconds by its clock.
	Got int64   `json:"got,omitempty"`
	At  float64 `json:"at,omitempty"`
}

// delivered counts the bytes of the bulk flows a server has read.
var delivered atomic.Int64

// resetPeak gives back what earlier runs left, and starts the peak again.
func resetPeak() {
	debug.FreeOSMemory()
	_ = os.WriteFile("/proc/self/clear_refs", []byte("5"), 0o600)
}

func readUsage() usage {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return usage{}
	}
	u := usage{CPU: float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6}
	b, _ := os.ReadFile("/proc/self/status")
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			kb, _ := strconv.ParseInt(strings.Fields(v)[0], 10, 64)
			u.RSS = kb << 10
		}
	}
	return u
}

// yamuxConfig is the carrier's, with the stream window to measure.
func yamuxConfig(window uint) *yamux.Config {
	c := yamux.DefaultConfig()
	c.LogOutput = io.Discard
	c.KeepAliveInterval = carrier.DefaultKeepalive
	c.ConnectionWriteTimeout = carrier.PingWait(0)
	c.MaxStreamWindowSize = uint32(window) //nolint:gosec // a flag
	return c
}

func selfSigned() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"carrierbench"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, nil
}

// server serves both transports on each port it is given, with that yamux
// stream window and, for the WebSocket, TCP congestion control.
func server(args []string) error {
	tc, err := selfSigned()
	if err != nil {
		return err
	}
	errs := make(chan error)
	for _, arg := range args {
		port, rest, _ := strings.Cut(arg, ",")
		size, congestion, _ := strings.Cut(rest, ",")
		window, err := strconv.ParseUint(size, 10, 32)
		if err != nil {
			return fmt.Errorf("%q is not PORT,WINDOW[,CONGESTION]: %w", arg, err)
		}
		if err := serve(":"+port, uint(window), congestion, tc, errs); err != nil {
			return err
		}
	}
	fmt.Println("ready")
	return <-errs
}

func serve(addr string, window uint, congestion string, tc *tls.Config, errs chan<- error) error {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { return setCongestion(c, congestion) }}
	tcp, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	var adm wscarrier.Admission
	ln, err := wscarrier.Listen(wscarrier.ListenConfig{Addr: addr, Inner: tcp, TLS: tc,
		// A token is asked for, so that what holds only before a peer is
		// authorized does not.
		Verify: func(context.Context, string) (string, error) { return "bench", nil },
		Mount:  func(a wscarrier.Admission) http.Handler { adm = a; return http.NotFoundHandler() }})
	if err != nil {
		return err
	}
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	if _, err := wtcarrier.Serve(wtcarrier.ServeConfig{Conn: udp, TLS: tc, Admission: adm}); err != nil {
		return err
	}
	go func() {
		for {
			pipe, err := ln.Accept()
			if err != nil {
				errs <- err
				return
			}
			go servePipe(pipe, window)
		}
	}()
	return nil
}

func servePipe(pipe net.Conn, window uint) {
	accept := func() (net.Conn, error) { return nil, io.EOF }
	if sp, ok := pipe.(carrier.StreamPipe); ok {
		accept = func() (net.Conn, error) { return sp.AcceptStream(context.Background()) }
	} else if sess, err := yamux.Server(pipe, yamuxConfig(window)); err == nil {
		accept = func() (net.Conn, error) { return sess.AcceptStream() }
	}
	defer func() { _ = pipe.Close() }()
	for {
		st, err := accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = st.Close() }()
			_ = serveFlow(st)
		}()
	}
}

func serveFlow(st net.Conn) error {
	kind := make([]byte, 1)
	if _, err := io.ReadFull(st, kind); err != nil {
		return err
	}
	switch kind[0] {
	case flowUp:
		return drain(st, &delivered)
	case flowDown:
		return fill(st)
	case flowRequest:
		buf := make([]byte, requestSize)
		for {
			if _, err := io.ReadFull(st, buf); err != nil {
				return err
			}
			if _, err := st.Write(buf); err != nil {
				return err
			}
		}
	case flowUsage:
		for {
			if _, err := io.ReadFull(st, kind); err != nil {
				return err
			}
			if kind[0] == usageBegin {
				resetPeak()
			}
			u := readUsage()
			u.Got, u.At = delivered.Load(), float64(time.Now().UnixNano())/1e9
			if err := json.NewEncoder(st).Encode(u); err != nil {
				return err
			}
		}
	}
	return errors.New("unknown flow")
}

func fill(w io.Writer) error {
	buf := make([]byte, chunk)
	_, _ = rand.Read(buf)
	for {
		if _, err := w.Write(buf); err != nil {
			return err
		}
	}
}

func drain(r io.Reader, n *atomic.Int64) error {
	buf := make([]byte, chunk)
	for {
		m, err := r.Read(buf)
		n.Add(int64(m))
		if err != nil {
			return err
		}
	}
}

// opener opens a flow.
type opener func(ctx context.Context) (net.Conn, error)

func dial(ctx context.Context, addr, kind string, window uint) (opener, error) {
	ws := wscarrier.DialConfig{URL: "wss://" + addr + path, Token: "bench", Proxy: wscarrier.NoProxy,
		TLS: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // a benchmark's own certificate
	if kind == "wt" {
		ws.URL = "wts://" + addr + path
		ws.HandshakeTimeout = 20 * time.Second
		p, err := wtcarrier.Dial(ctx, wtcarrier.DialConfig{DialConfig: ws})
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context) (net.Conn, error) { return p.OpenStream(ctx) }, nil
	}
	pipe, err := wscarrier.Dial(ctx, ws)
	if err != nil {
		return nil, err
	}
	sess, err := yamux.Client(pipe, yamuxConfig(window))
	if err != nil {
		return nil, err
	}
	return func(context.Context) (net.Conn, error) { return sess.OpenStream() }, nil
}

// result is one run.
type result struct {
	Variant  string    `json:"variant"`
	Scenario string    `json:"scenario"`
	Up       int       `json:"up"`
	Down     int       `json:"down"`
	Seconds  float64   `json:"seconds"`
	UpMbps   float64   `json:"up_mbps"`
	DownMbps float64   `json:"down_mbps"`
	Client   usage     `json:"client"` // CPU per GB moved, not in all
	Server   usage     `json:"server"`
	Latency  []float64 `json:"latency_ms"`
	Lost     int       `json:"lost"` // requests never answered
	Err      string    `json:"err,omitempty"`
}

type clientFlags struct {
	addr, kind, variant, scenario string
	window                        uint
	up, down                      int
	warm, run, every, wait        time.Duration
	serial                        bool
}

func client(args []string) error {
	var f clientFlags
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	fs.StringVar(&f.addr, "connect", "", "the server's host:port")
	fs.StringVar(&f.kind, "carrier", "ws", "ws, ws2 or wt")
	fs.UintVar(&f.window, "window", 256<<10, "yamux stream window")
	fs.IntVar(&f.up, "up", 1, "bulk flows to the server")
	fs.IntVar(&f.down, "down", 1, "bulk flows from the server")
	fs.DurationVar(&f.warm, "warm", 2*time.Second, "time before measuring")
	fs.DurationVar(&f.run, "time", 6*time.Second, "time measured")
	fs.DurationVar(&f.every, "every", 20*time.Millisecond, "time between requests")
	fs.BoolVar(&f.serial, "serial", false, "send each request once the last is answered, not on a schedule")
	fs.DurationVar(&f.wait, "wait", 60*time.Second, "time the last answers may take")
	fs.StringVar(&f.variant, "variant", "", "name of the variant, for the report")
	fs.StringVar(&f.scenario, "scenario", "", "name of the network, for the report")
	_ = fs.Parse(args)
	res, err := run(f)
	res.Variant, res.Scenario, res.Up, res.Down = f.variant, f.scenario, f.up, f.down
	if err != nil {
		res.Err = err.Error()
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}

func run(f clientFlags) (result, error) {
	var res result
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bulk, err := dial(ctx, f.addr, strings.TrimSuffix(f.kind, "2"), f.window)
	if err != nil {
		return res, err
	}
	rest := bulk
	if f.kind == "ws2" {
		if rest, err = dial(ctx, f.addr, "ws", f.window); err != nil {
			return res, err
		}
	}
	open := func(o opener, kind byte) (net.Conn, error) {
		st, err := o(ctx)
		if err == nil {
			_, err = st.Write([]byte{kind})
		}
		return st, err
	}
	// The server's usage is asked for over a connection of its own, which the
	// carrier cannot hold up.
	aside, err := dial(ctx, f.addr, "ws", f.window)
	if err != nil {
		return res, err
	}
	use, err := open(aside, flowUsage)
	if err != nil {
		return res, err
	}
	usageNow := func(which byte) (u usage, err error) {
		if _, err = use.Write([]byte{which}); err == nil {
			err = json.NewDecoder(use).Decode(&u)
		}
		return u, err
	}
	req, err := open(rest, flowRequest)
	if err != nil {
		return res, err
	}
	var got atomic.Int64
	// All are open before any has data to send.
	var ups, downs []net.Conn
	for range f.up {
		st, err := open(bulk, flowUp)
		if err != nil {
			return res, err
		}
		ups = append(ups, st)
	}
	for range f.down {
		st, err := open(bulk, flowDown)
		if err != nil {
			return res, err
		}
		downs = append(downs, st)
	}
	for _, st := range ups {
		go func() { _ = fill(st) }()
	}
	for _, st := range downs {
		go func() { _ = drain(st, &got) }()
	}
	time.Sleep(f.warm)

	s0, err := usageNow(usageBegin)
	if err != nil {
		return res, err
	}
	resetPeak()
	c0, got0, start := readUsage(), got.Load(), time.Now()
	lat := newLatency(req)
	if f.serial {
		lat.serial(f.every, f.run)
	} else {
		lat.schedule(f.every, int(f.run/f.every))
	}
	took := time.Since(start).Seconds()
	got1, c1 := got.Load(), readUsage()
	s1, err := usageNow(usageEnd)
	if err != nil {
		return res, err
	}
	// The bulk flows go on until the last request is answered.
	res.Latency, res.Lost = lat.wait(f.wait)
	select {
	case <-lat.finished:
		err = errors.New("the carrier died")
	default:
	}
	res.Seconds = took
	res.UpMbps = float64(s1.Got-s0.Got) * 8 / 1e6 / (s1.At - s0.At)
	res.DownMbps = float64(got1-got0) * 8 / 1e6 / took
	gb := (res.UpMbps + res.DownMbps) * took / 8e3
	if gb > 0 {
		res.Client = usage{CPU: (c1.CPU - c0.CPU) / gb, RSS: c1.RSS}
		res.Server = usage{CPU: (s1.CPU - s0.CPU) / gb, RSS: s1.RSS}
	}
	return res, err
}

// latency times requests on a flow.
type latency struct {
	st       net.Conn
	mu       sync.Mutex
	due      []time.Time // when each request was to be sent
	ms       []float64
	changed  chan struct{} // an answer came
	finished chan struct{} // none will come any more
}

func newLatency(st net.Conn) *latency {
	l := &latency{st: st, changed: make(chan struct{}, 1), finished: make(chan struct{})}
	go l.receive()
	return l
}

func (l *latency) request(at time.Time) error {
	l.mu.Lock()
	l.due = append(l.due, at)
	l.mu.Unlock()
	_, err := l.st.Write(make([]byte, requestSize))
	return err
}

// schedule sends n requests every so often, whether or not the last was
// answered, and times each from when it was due.
func (l *latency) schedule(every time.Duration, n int) {
	start := time.Now()
	for i := range n {
		at := start.Add(time.Duration(i) * every)
		time.Sleep(time.Until(at))
		if l.request(at) != nil {
			return
		}
	}
}

// serial sends requests for the time it is given, each once the last was
// answered, and no closer together than every.
func (l *latency) serial(every, during time.Duration) {
	for end := time.Now().Add(during); time.Now().Before(end); {
		at := time.Now()
		if l.request(at) != nil {
			return
		}
		select {
		case <-l.changed:
		case <-l.finished:
			return
		case <-time.After(time.Until(end)):
			return
		}
		time.Sleep(time.Until(at.Add(every)))
	}
}

func (l *latency) receive() {
	defer close(l.finished)
	buf := make([]byte, requestSize)
	for {
		if _, err := io.ReadFull(l.st, buf); err != nil {
			return
		}
		l.mu.Lock()
		l.ms = append(l.ms, float64(time.Since(l.due[len(l.ms)]))/1e6)
		l.mu.Unlock()
		select {
		case l.changed <- struct{}{}:
		default:
		}
	}
}

// wait gives the last answers d to arrive, and returns the delays and how many
// requests had none.
func (l *latency) wait(d time.Duration) (ms []float64, lost int) {
	end := time.After(d)
	for {
		l.mu.Lock()
		ms, lost = slices.Clone(l.ms), len(l.due)-len(l.ms)
		l.mu.Unlock()
		if lost == 0 {
			return ms, 0
		}
		select {
		case <-l.changed:
		case <-l.finished:
			return ms, lost
		case <-end:
			return ms, lost
		}
	}
}
