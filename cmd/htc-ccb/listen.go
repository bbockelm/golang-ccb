package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/security"
	cedarserver "github.com/htcondor/cedar/server"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"
	"github.com/htcondor/golang-htcondor/logging"
	"github.com/htcondor/golang-htcondor/sharedport"
)

// defaultSharedPortID is the shared-port id the broker registers under when it
// joins condor_shared_port by itself, and the one the documentation has
// condor_master give it (CCB_ARGS = -sock ccb). A fixed id keeps the broker's
// contact, and every CCB_ADDRESS that names it, the same across restarts.
const defaultSharedPortID = "ccb"

// generatedSharedPortID matches an id HTCondor makes up for a daemon
// (<name>_<pid>_<hex>, SharedPortEndpoint::GenerateEndpointName). It changes
// when the process that chose it restarts.
var generatedSharedPortID = regexp.MustCompile(`_[0-9]+_[0-9a-f]{4}(_[0-9]+)?$`)

// commandSocket is the one socket the broker serves CEDAR on.
type commandSocket struct {
	ln net.Listener
	// sharedPortID is the socket's shared-port id; "" when it is not behind
	// condor_shared_port.
	sharedPortID string
	// advertised is the shared-port sinful of a socket this program registered
	// itself; "" otherwise.
	advertised string
}

// openCommandSocket picks the broker's command socket. CEDAR goes through
// condor_shared_port whenever there is one, and the broker opens no second
// CEDAR port:
//
//   - under condor_master, the socket the master passes down: its shared-port
//     endpoint, or its command socket when the pool turned shared port off;
//   - otherwise, with a condor_shared_port running on the host, an endpoint
//     registered with it under the id sock (default "ccb");
//   - otherwise -listen.
//
// -listen is ignored, with a log line saying so, in the first two cases.
// diagnostic is true for the modes that exit before serving (-carrier-check,
// -finish-login); they keep golang-htcondor's per-process id rather than take
// the fixed one a running broker on the host may hold.
func openCommandSocket(d *daemon.Daemon, listen string, listenExplicit bool, sock string, diagnostic bool, log *logging.Logger) (commandSocket, error) {
	if !d.UnderMaster() && !diagnostic {
		id := sock
		if id == "" {
			id = defaultSharedPortID
		}
		ln, advertised, err := registerSharedPort(d.Config(), id, log)
		if err != nil {
			return commandSocket{}, err
		}
		if ln != nil {
			logListenIgnored(log, listenExplicit, listen, "the broker registered with condor_shared_port")
			return commandSocket{ln: ln, sharedPortID: id, advertised: advertised}, nil
		}
	}

	ln, err := d.Listener(func() (net.Listener, error) {
		return net.Listen("tcp", listen)
	})
	if err != nil {
		return commandSocket{}, err
	}
	cs := commandSocket{ln: ln, sharedPortID: d.SharedPortName()}
	if !d.BoundFallbackListener() {
		why := "the broker serves on the command socket condor_master passed it"
		if cs.sharedPortID != "" {
			why = "the broker serves through condor_shared_port"
		}
		logListenIgnored(log, listenExplicit, listen, why)
	}
	if cs.sharedPortID != "" && generatedSharedPortID.MatchString(cs.sharedPortID) {
		log.Warn(logging.DestinationGeneral,
			"the broker's shared-port id was generated and changes when condor_master restarts, and with it every CCB contact; set CCB_ARGS = -sock "+defaultSharedPortID+" for a fixed one",
			"sock", cs.sharedPortID)
	}
	return cs, nil
}

func logListenIgnored(log *logging.Logger, explicit bool, listen, why string) {
	if !explicit {
		return
	}
	log.Warn(logging.DestinationGeneral,
		"-listen (CCB_LISTEN) is ignored: "+why+" and opens no CEDAR port of its own",
		"listen", listen)
}

// registerSharedPort registers a socket named id in condor_shared_port's
// socket directory, as a DaemonCore daemon started with -sock does, and
// returns it with the address peers reach it at (the shared-port server's
// address with sock=id).
//
// It returns a nil listener when there is no shared port to join: shared port
// off (CCB_USE_SHARED_PORT, USE_SHARED_PORT), no socket directory, or no
// shared-port server ad to take the address from. An id held by a running
// daemon is an error: the broker would take that daemon's connections.
func registerSharedPort(cfg *config.Config, id string, log *logging.Logger) (net.Listener, string, error) {
	if !configBool(cfg, "CCB_USE_SHARED_PORT", configBool(cfg, "USE_SHARED_PORT", true)) {
		return nil, "", nil
	}
	if !addresses.IsValidSharedPortID(id) {
		return nil, "", fmt.Errorf("-sock %q is not a shared-port id (letters, digits, '.', '-', '_')", id)
	}
	dir := daemonSocketDir(cfg)
	if dir == "" {
		return nil, "", nil
	}
	server, err := sharedPortServerAddress(cfg)
	if err != nil {
		log.Info(logging.DestinationGeneral, "no condor_shared_port to join", "reason", err.Error())
		return nil, "", nil
	}
	path := filepath.Join(dir, id)
	if socketInUse(path) {
		return nil, "", fmt.Errorf("shared-port id %q is held by a running daemon (%s); give this broker another with -sock", id, path)
	}
	ln, err := sharedport.Listen(path, sharedport.Options{
		HandshakeTimeout: 10 * time.Second,
		Logf: func(format string, args ...any) {
			log.Warn(logging.DestinationGeneral, "shared-port event", "msg", fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		return nil, "", fmt.Errorf("registering shared-port id %q: %w", id, err)
	}
	advertised := strings.Trim(addresses.WithParam(server, "sock", id), "<>")
	advertised = daemon.WithHostAlias(advertised, cfg)
	log.Info(logging.DestinationGeneral, "registered with condor_shared_port", "sock", id, "address", advertised)
	return ln, advertised, nil
}

// socketInUse reports whether a process accepts connections on the Unix socket
// at path. A socket left behind by an exited process refuses them.
func socketInUse(path string) bool {
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, syscall.ENOENT)
	}
	_ = c.Close()
	return true
}

// daemonSocketDir is DAEMON_SOCKET_DIR, with "auto" meaning $(LOCK)/daemon_sock,
// the directory condor_shared_port forwards to.
func daemonSocketDir(cfg *config.Config) string {
	if v := configString(cfg, "DAEMON_SOCKET_DIR", "auto"); v != "auto" {
		return v
	}
	if lock := configString(cfg, "LOCK", ""); lock != "" {
		return filepath.Join(lock, "daemon_sock")
	}
	return ""
}

// sharedPortServerAddress is condor_shared_port's address (MyAddress), from the
// ad it writes at SHARED_PORT_DAEMON_AD_FILE when it starts.
func sharedPortServerAddress(cfg *config.Config) (string, error) {
	file := configString(cfg, "SHARED_PORT_DAEMON_AD_FILE", "")
	if file == "" {
		return "", errors.New("SHARED_PORT_DAEMON_AD_FILE is not set")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	ad, err := classad.ParseOld(string(data))
	if err != nil {
		return "", fmt.Errorf("parsing %s: %w", file, err)
	}
	addr, ok := ad.EvaluateAttrString("MyAddress")
	if !ok || strings.TrimSpace(addr) == "" {
		return "", fmt.Errorf("%s has no MyAddress", file)
	}
	return strings.TrimSpace(addr), nil
}

// bindSharedPortID has every per-level policy on cs check FS authentication's
// channel binding against id, as daemon.ServerSecurityConfig does for an
// endpoint golang-htcondor opened. Used for an endpoint this program
// registered; the base policy is set where it is built.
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
