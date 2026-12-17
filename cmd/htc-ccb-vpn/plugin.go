//go:build unix

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// The Docker side: a remote network driver, which Docker calls with JSON over
// HTTP on a unix socket in its plugin directory.
//
// For each container that joins one of the driver's networks the plugin makes
// a tun, offers it to the broker, and names it to Docker, which moves it into
// the container and gives it its address. The container has no other
// interface. The plugin holds the tun and the connection that keeps the
// broker's session, so when the plugin dies both end, and the container is
// left with no network rather than another one.

const (
	defaultPluginSocket = "/run/docker/plugins/htc-ccb-vpn.sock"
	// hostPrefix begins the name of an interface until Docker moves it into
	// the container, where its name is containerPrefix and a number.
	hostPrefix      = "ccb"
	containerPrefix = "condor"

	// offerTimeout bounds opening a session. The broker answers sooner: it
	// gives its exit ten seconds.
	offerTimeout = 20 * time.Second
	// reconnectMin and reconnectMax are how long apart a lost broker is tried.
	reconnectMin = 250 * time.Millisecond
	reconnectMax = 5 * time.Second
	// joinWait is how long Join waits for a broker that is not serving yet.
	// When Docker starts, it starts the broker's container and the jobs' at
	// once, and does not start again a job whose Join failed.
	joinWait = 30 * time.Second
	// sweepEvery is how often the plugin looks for interfaces whose
	// containers are gone without Docker having said so.
	sweepEvery = 10 * time.Second
)

// tunnel is a container's interface.
type tunnel interface {
	fd() int
	setMTU(mtu int) error
	// gone reports that the interface no longer exists, as when the
	// container's network namespace has been destroyed.
	gone() bool
	Close() error
}

// driver is the plugin.
type driver struct {
	socket  string // the broker's
	log     *slog.Logger
	makeTun func(name string) (tunnel, error)
	// joinWait is the constant's; after is time.After. Tests set them.
	joinWait time.Duration
	after    func(time.Duration) <-chan time.Time

	mu        sync.Mutex
	endpoints map[string]*endpoint // by Docker's ID
}

// endpoint is a container's attachment to a network. It is all the plugin
// remembers. A network is only a subnet, which every endpoint comes with, so
// networks made before the plugin last started work like any other.
type endpoint struct {
	id, network string
	address     netip.Prefix

	// Under driver.mu.
	joined bool
	conn   *connection // once Join has succeeded
}

// connection is a container's interface and the session it is in.
type connection struct {
	tun  tunnel
	stop context.CancelFunc // ends keep
	done chan struct{}      // closed when keep has returned
}

// close ends the session and removes the interface.
func (c *connection) close() {
	if c == nil {
		return
	}
	c.stop()
	<-c.done
	_ = c.tun.Close()
}

func newDriver(socket string, log *slog.Logger) *driver {
	return &driver{
		socket: socket, log: log, makeTun: makeTun,
		joinWait: joinWait, after: time.After,
		endpoints: map[string]*endpoint{},
	}
}

// runPlugin serves Docker until SIGTERM or SIGINT.
func runPlugin(socket, pluginSocket string) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	l, err := listenPlugin(pluginSocket)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(pluginSocket) }()
	log.Info("serving the Docker network driver", "socket", pluginSocket, "htc_ccb", socket)
	return newDriver(socket, log).serve(ctx, l)
}

// listenPlugin creates the plugin's socket in place of one left by a plugin
// that is gone, but not of one that still answers.
func listenPlugin(path string) (net.Listener, error) {
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		_ = c.Close()
		return nil, fmt.Errorf("another htc-ccb-vpn is serving %s", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// serve answers Docker on l until ctx ends, and then ends every session.
func (d *driver) serve(ctx context.Context, l net.Listener) error {
	srv := &http.Server{Handler: d.handler(), ReadHeaderTimeout: 10 * time.Second}
	defer context.AfterFunc(ctx, func() { _ = srv.Close() })()
	var sweeping sync.WaitGroup
	sweeping.Go(func() {
		tick := time.NewTicker(sweepEvery)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				d.sweep()
			}
		}
	})
	err := srv.Serve(l)
	if ctx.Err() != nil {
		err = nil
	}
	sweeping.Wait()
	for _, ep := range d.take(func(*endpoint) bool { return true }) {
		ep.conn.close()
	}
	return err
}

// handler answers the calls of Docker's network driver protocol.
func (d *driver) handler() http.Handler {
	mux := http.NewServeMux()
	handle := func(method string, f func(body []byte) (any, error)) {
		mux.HandleFunc("POST /"+method, func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			var reply any
			if err == nil {
				reply, err = f(body)
			}
			if err != nil {
				d.log.Error("call failed", "method", method, "error", err)
				reply = map[string]string{"Err": "htc-ccb-vpn: " + err.Error()}
			}
			w.Header().Set("Content-Type", "application/vnd.docker.plugins.v1.2+json")
			_ = json.NewEncoder(w).Encode(reply)
		})
	}
	handle("Plugin.Activate", func([]byte) (any, error) {
		return map[string][]string{"Implements": {"NetworkDriver"}}, nil
	})
	handle("NetworkDriver.GetCapabilities", func([]byte) (any, error) {
		return map[string]string{"Scope": "local", "ConnectivityScope": "local"}, nil
	})
	handle("NetworkDriver.CreateNetwork", call(createNetwork))
	handle("NetworkDriver.CreateEndpoint", call(d.createEndpoint))
	handle("NetworkDriver.EndpointOperInfo", func([]byte) (any, error) {
		return map[string]any{"Value": map[string]any{}}, nil
	})
	handle("NetworkDriver.Join", call(d.join))
	handle("NetworkDriver.ProgramExternalConnectivity", call(func(r endpointCall) (any, error) {
		return struct{}{}, r.Options.unsupported()
	}))
	// Ending what has already ended is not an error: after a restart the
	// plugin hears of endpoints it has never known.
	handle("NetworkDriver.Leave", call(d.leave))
	handle("NetworkDriver.DeleteEndpoint", call(d.leave))
	for _, m := range []string{"DeleteNetwork", "RevokeExternalConnectivity", "DiscoverNew", "DiscoverDelete"} {
		handle("NetworkDriver."+m, func([]byte) (any, error) { return struct{}{}, nil })
	}
	return mux
}

// call adapts a method of one JSON argument.
func call[T any](f func(T) (any, error)) func([]byte) (any, error) {
	return func(body []byte) (any, error) {
		var req T
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, fmt.Errorf("unreadable request: %w", err)
		}
		return f(req)
	}
}

type networkCall struct {
	NetworkID string
	IPv4Data  []ipamData
	IPv6Data  []ipamData
}

type ipamData struct {
	Pool    string
	Gateway string
}

// gatewayOf is the address the broker answers on in a subnet: its first.
func gatewayOf(subnet netip.Prefix) netip.Addr { return subnet.Masked().Addr().Next() }

// createNetwork checks that a network is one the driver can serve.
func createNetwork(r networkCall) (any, error) {
	if len(r.IPv6Data) > 0 {
		return nil, errors.New("these networks are IPv4 only; leave out --ipv6")
	}
	if len(r.IPv4Data) != 1 {
		return nil, errors.New("a network needs one IPv4 subnet; give one --subnet")
	}
	subnet, err := netip.ParsePrefix(r.IPv4Data[0].Pool)
	if err != nil || !subnet.Addr().Is4() || subnet.Bits() > 30 {
		return nil, fmt.Errorf("the subnet %q is not an IPv4 subnet with room for a container", r.IPv4Data[0].Pool)
	}
	// The gateway is not remembered, so it has to be the one that an
	// endpoint's address implies.
	if gw := r.IPv4Data[0].Gateway; gw != "" {
		if p, err := netip.ParsePrefix(gw); err != nil || p.Addr() != gatewayOf(subnet) {
			return nil, fmt.Errorf("the gateway %s must be the subnet's first address, %s", gw, gatewayOf(subnet))
		}
	}
	return struct{}{}, nil
}

type endpointCall struct {
	NetworkID  string
	EndpointID string
	Interface  struct{ Address, AddressIPv6 string }
	Options    endpointOptions
}

type endpointOptions struct {
	PortMap    []json.RawMessage `json:"com.docker.network.portmap"`
	DNSServers []netip.Addr      `json:"com.docker.network.endpoint.dnsservers"`
}

// checkDNS refuses a container whose names would be looked up from this host.
// Docker answers the container's queries itself. It asks the servers --dns
// names from inside the container, but with none it asks the host's own, and
// from the host, and so it does a loopback address.
func (o endpointOptions) checkDNS(gw netip.Addr) error {
	for _, a := range o.DNSServers {
		if a.Unmap().IsLoopback() {
			return fmt.Errorf("the container's DNS server %s would be asked from the host; use --dns %s", a, gw)
		}
	}
	if len(o.DNSServers) == 0 {
		return fmt.Errorf("the container has no DNS server of its own, so its names would be looked up from the host; use --dns %s", gw)
	}
	return nil
}

// unsupported refuses a container that publishes ports, which would otherwise
// start and not be reachable on them.
func (o endpointOptions) unsupported() error {
	if len(o.PortMap) > 0 {
		return errors.New("ports cannot be published from this network; nothing outside can connect to it")
	}
	return nil
}

func (d *driver) createEndpoint(r endpointCall) (any, error) {
	if err := r.Options.unsupported(); err != nil {
		return nil, err
	}
	addr, err := netip.ParsePrefix(r.Interface.Address)
	if err != nil || !addr.Addr().Is4() {
		return nil, fmt.Errorf("the container's address %q is not an IPv4 address and prefix length", r.Interface.Address)
	}
	if err := r.Options.checkDNS(gatewayOf(addr)); err != nil {
		return nil, err
	}
	if r.EndpointID == "" {
		return nil, errors.New("the endpoint has no ID")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.endpoints[r.EndpointID] != nil {
		return nil, fmt.Errorf("endpoint %s exists", short(r.EndpointID))
	}
	d.endpoints[r.EndpointID] = &endpoint{id: r.EndpointID, network: r.NetworkID, address: addr}
	// An empty Interface keeps the address Docker chose.
	return map[string]any{"Interface": struct{}{}}, nil
}

// join makes the container's interface. An error keeps the container from
// starting, so one never runs without its network.
func (d *driver) join(r endpointCall) (any, error) {
	d.mu.Lock()
	ep := d.endpoints[r.EndpointID]
	if ep == nil || ep.joined {
		d.mu.Unlock()
		return nil, fmt.Errorf("endpoint %s is not waiting to join", short(r.EndpointID))
	}
	ep.joined = true
	d.mu.Unlock()

	name := hostPrefix + r.EndpointID[:min(8, len(r.EndpointID))]
	conn, err := d.connect(ep, name)
	d.mu.Lock()
	if err != nil {
		ep.joined = false
	} else if d.endpoints[ep.id] != ep {
		err = fmt.Errorf("endpoint %s was deleted as it joined", short(ep.id))
	} else {
		ep.conn = conn
	}
	d.mu.Unlock()
	if err != nil {
		conn.close()
		return nil, err
	}
	d.log.Info("container connected", "endpoint", short(ep.id), "network", short(ep.network), "address", ep.address)
	return map[string]any{
		"InterfaceName": map[string]string{"SrcName": name, "DstPrefix": containerPrefix},
		"Gateway":       gatewayOf(ep.address).String(),
		// Without this Docker would attach the container to a bridge of its
		// own for the way out.
		"DisableGatewayService": true,
	}, nil
}

// connect makes ep's interface and opens its session.
func (d *driver) connect(ep *endpoint, name string) (*connection, error) {
	t, err := d.makeTun(name)
	if err != nil {
		return nil, err
	}
	c, plan, err := d.firstOffer(ep, t)
	if err == nil {
		if err = t.setMTU(plan.MTU); err != nil {
			_ = c.Close()
		}
	}
	if err != nil {
		_ = t.Close()
		return nil, err
	}
	ctx, stop := context.WithCancel(context.Background())
	conn := &connection{tun: t, stop: stop, done: make(chan struct{})}
	go func() {
		defer close(conn.done)
		d.keep(ctx, ep, t, c)
	}()
	return conn, nil
}

// firstOffer offers ep's interface, waiting up to joinWait for a broker that
// is not serving yet. A broker that refuses is not asked again.
func (d *driver) firstOffer(ep *endpoint, t tunnel) (*net.UnixConn, vpnwire.Plan, error) {
	giveUp := time.Now().Add(d.joinWait)
	for wait := reconnectMin; ; wait = min(2*wait, reconnectMax) {
		c, plan, err := d.offer(ep, t)
		left := time.Until(giveUp)
		if err == nil || !errors.Is(err, errNotServing) || left <= 0 {
			return c, plan, err
		}
		if wait == reconnectMin {
			d.log.Info("waiting for htc-ccb", "endpoint", short(ep.id), "error", err)
		}
		<-d.after(min(wait, left))
	}
}

func (d *driver) offer(ep *endpoint, t tunnel) (*net.UnixConn, vpnwire.Plan, error) {
	return offerTun(d.socket, t.fd(), vpnwire.Hello{
		Label:   "docker network " + short(ep.network) + " endpoint " + short(ep.id),
		Address: ep.address, Gateway: gatewayOf(ep.address),
	})
}

// keep holds ep's session until ctx ends. When the broker goes away it offers
// the interface to the next one: connections through the old broker are lost,
// and the container's network works again without its being restarted.
func (d *driver) keep(ctx context.Context, ep *endpoint, t tunnel, c *net.UnixConn) {
	log := d.log.With("endpoint", short(ep.id))
	for {
		unhook := context.AfterFunc(ctx, func() { _ = c.Close() })
		_, _ = io.Copy(io.Discard, c)
		unhook()
		_ = c.Close()
		if ctx.Err() != nil {
			return
		}
		log.Warn("lost htc-ccb; the container has no network until it is back")
		var err error
		for wait, last := reconnectMin, ""; ; wait = min(2*wait, reconnectMax) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			if c, _, err = d.offer(ep, t); err == nil {
				break
			}
			if err.Error() != last {
				last = err.Error()
				log.Warn("htc-ccb is not back yet", "error", err)
			}
		}
		log.Info("htc-ccb is back; the container is connected again")
	}
}

// offerTun opens a session with the broker for a tun. It lasts until the
// connection is closed.
func offerTun(socket string, fd int, h vpnwire.Hello) (*net.UnixConn, vpnwire.Plan, error) {
	c, err := dialBroker(socket)
	if err != nil {
		return nil, vpnwire.Plan{}, err
	}
	plan, err := vpnwire.Offer(c, h, fd, offerTimeout)
	if err != nil {
		_ = c.Close()
		return nil, vpnwire.Plan{}, err
	}
	return c, plan, nil
}

var errNotServing = errors.New("htc-ccb is not serving its VPN socket")

func dialBroker(socket string) (*net.UnixConn, error) {
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNotServing, err)
	}
	return c, nil
}

func (d *driver) leave(r endpointCall) (any, error) {
	for _, ep := range d.take(func(ep *endpoint) bool { return ep.id == r.EndpointID }) {
		ep.conn.close()
		d.log.Info("container disconnected", "endpoint", short(ep.id))
	}
	return struct{}{}, nil
}

// take removes the endpoints that match.
func (d *driver) take(match func(*endpoint) bool) []*endpoint {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []*endpoint
	for id, ep := range d.endpoints {
		if match(ep) {
			delete(d.endpoints, id)
			out = append(out, ep)
		}
	}
	return out
}

// sweep ends the sessions of containers that are gone. Docker says when one
// leaves, unless Docker itself was killed.
func (d *driver) sweep() {
	for _, ep := range d.take(func(ep *endpoint) bool { return ep.conn != nil && ep.conn.tun.gone() }) {
		ep.conn.close()
		d.log.Info("container gone", "endpoint", short(ep.id))
	}
}

// short is a Docker ID as its command line prints it.
func short(id string) string { return id[:min(12, len(id))] }
