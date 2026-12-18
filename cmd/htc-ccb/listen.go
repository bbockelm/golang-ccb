package main

import (
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/golang-htcondor/daemon"
	"github.com/htcondor/golang-htcondor/logging"
	"github.com/htcondor/golang-htcondor/sharedport"
)

// generatedSharedPortID matches an id made up for a daemon, as
// SharedPortEndpoint::GenerateEndpointName makes them: <name>_<pid>_<hex>,
// with a sequence number after for a process's second and later endpoints.
var generatedSharedPortID = regexp.MustCompile(`_[0-9]+_[0-9a-f]{4}(_[0-9]+)?$`)

// commandSocket is what the broker serves CEDAR on.
type commandSocket struct {
	// ln is the command socket: condor_master's, a shared-port endpoint, or
	// the -listen bind.
	ln net.Listener
	// sharedPortID is ln's shared-port id; "" when it is not behind
	// condor_shared_port.
	sharedPortID string
	// advertised is ln's shared-port sinful when the endpoint was
	// registered here under -sock or -local-name; "" otherwise.
	advertised string
	// extra is the -listen bind, when -listen was given explicitly and ln is
	// not it; nil otherwise.
	extra net.Listener
}

// listeners is every socket the broker serves on.
func (cs commandSocket) listeners() []net.Listener {
	if cs.extra != nil {
		return []net.Listener{cs.ln, cs.extra}
	}
	return []net.Listener{cs.ln}
}

// close closes every socket the broker serves on.
func (cs commandSocket) close() {
	for _, ln := range cs.listeners() {
		_ = ln.Close()
	}
}

// renamed reports whether ln's shared-port id is not the one golang-htcondor
// registered, so the security policy it built names the wrong one.
func (cs commandSocket) renamed(d *daemon.Daemon) bool {
	return cs.sharedPortID != "" && cs.sharedPortID != d.SharedPortName()
}

// openCommandSocket picks the broker's command socket as a DaemonCore daemon
// does:
//
//   - the socket condor_master passes down: its shared-port endpoint, or the
//     command socket it made for -p;
//   - otherwise, when the host runs condor_shared_port, an endpoint
//     registered with it: named exactly sock (-sock) when given, else
//     <name>_<pid>_<random> after localName (-local-name) or the subsystem
//     (SharedPortEndpoint's constructor);
//   - otherwise a bind of listen.
//
// An explicitly given -listen (listenExplicit) is bound as well when the
// command socket is not already that bind.
//
// diagnostic is true for the modes that exit before serving (-carrier-check,
// -finish-login): they keep a generated id, never taking the -sock of a
// broker that may be running on the host.
func openCommandSocket(d *daemon.Daemon, listen string, listenExplicit bool, sock, localName string, diagnostic bool, log *logging.Logger) (commandSocket, error) {
	if sock != "" && (sock == "." || sock == ".." || !addresses.IsValidSharedPortID(sock)) {
		return commandSocket{}, fmt.Errorf("-sock %q is not a shared-port id (letters, digits, '.', '-' and '_'; not \".\" or \"..\")", sock)
	}
	ln, err := d.Listener(func() (net.Listener, error) {
		return net.Listen("tcp", listen)
	})
	if err != nil {
		return commandSocket{}, err
	}
	cs := commandSocket{ln: ln, sharedPortID: d.SharedPortName()}

	// Nothing was inherited and golang-htcondor registered an endpoint named
	// after the subsystem; register the one -sock or -local-name names.
	if cs.sharedPortID != "" && !d.AdoptedInheritedListener() && !diagnostic {
		id := sock
		if id == "" && localName != "" {
			id = generateEndpointName(localName)
		}
		if id != "" {
			if cs, err = renameEndpoint(d, cs, id, log); err != nil {
				return commandSocket{}, err
			}
		}
	}

	// -sock names a shared-port endpoint; with none (shared port off, or the
	// socket directory not writable) it has nothing to name.
	if sock != "" && cs.sharedPortID == "" {
		log.Warn(logging.DestinationGeneral,
			"-sock is not used: the command socket is not behind condor_shared_port",
			"sock", sock, "command_socket", cs.ln.Addr().String())
	}

	if cs.sharedPortID != "" && generatedSharedPortID.MatchString(cs.sharedPortID) {
		log.Info(logging.DestinationGeneral,
			"the shared-port id was generated and changes when the process that named it restarts; -sock <id> in CCB_ARGS gives a fixed one",
			"sock", cs.sharedPortID)
	}

	if listenExplicit && !d.BoundFallbackListener() {
		extra, err := net.Listen("tcp", listen)
		if err != nil {
			_ = cs.ln.Close()
			return commandSocket{}, fmt.Errorf("binding -listen %q: %w", listen, err)
		}
		cs.extra = extra
	}
	return cs, nil
}

// renameEndpoint replaces the shared-port endpoint golang-htcondor
// registered with one named id, in the same socket directory. Like
// SharedPortEndpoint, it removes a socket already at that name, taking it to
// be left over from an exited process.
func renameEndpoint(d *daemon.Daemon, cs commandSocket, id string, log *logging.Logger) (commandSocket, error) {
	spl, ok := cs.ln.(*sharedport.Listener)
	if !ok || spl.SocketPath() == "" {
		return cs, fmt.Errorf("shared-port endpoint %s is not a socket in the daemon socket directory", cs.ln.Addr())
	}
	sinful, ok := d.AdvertisedSinful()
	if !ok {
		return cs, fmt.Errorf("no address for shared-port endpoint %s", cs.sharedPortID)
	}
	path := filepath.Join(filepath.Dir(spl.SocketPath()), id)
	_ = cs.ln.Close()
	ln, err := sharedport.Listen(path, sharedport.Options{
		HandshakeTimeout: 10 * time.Second,
		Logf: func(format string, args ...any) {
			log.Warn(logging.DestinationGeneral, "shared-port event", "msg", fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		return cs, fmt.Errorf("registering shared-port id %q: %w", id, err)
	}
	advertised := strings.Trim(addresses.WithParam(sinful, "sock", id), "<>")
	log.Info(logging.DestinationGeneral, "registered with condor_shared_port", "sock", id, "address", advertised)
	return commandSocket{ln: ln, sharedPortID: id, advertised: advertised}, nil
}

// generateEndpointName makes a shared-port id as HTCondor's
// SharedPortEndpoint::GenerateEndpointName does for a process's first
// endpoint: "<lowercased name>_<pid>_<%04x random>".
func generateEndpointName(name string) string {
	return fmt.Sprintf("%s_%d_%04x", strings.ToLower(name), os.Getpid(), rand.N(uint32(0x10000)))
}

// bindSharedPortID has every per-level policy on cs check FS authentication's
// channel binding against id, as daemon.ServerSecurityConfig does for the
// endpoint golang-htcondor registered. Used for an endpoint registered here;
// the base policy is set where it is built.
func bindSharedPortID(cs *cedarserver.Server, id string) {
	inner := cs.SecurityConfigForCommand
	if inner == nil {
		return
	}
	cs.SecurityConfigForCommand = func(command int) *security.SecurityConfig {
		sc := inner(command)
		if sc == nil || sc.SharedPortID == id {
			return sc
		}
		cp := *sc
		cp.SharedPortID = id
		return &cp
	}
}
