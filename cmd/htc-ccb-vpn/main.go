//go:build unix

// Command htc-ccb-vpn puts jobs on the network an htc-ccb on the same host
// carries to its exit (CCB_VPN_SOCKET), and on no other.
//
//	htc-ccb-vpn plugin                  a Docker network driver
//	htc-ccb-vpn exec -- COMMAND ARGS... one command, run by any user
//
// It makes the interfaces and hands them to the broker; no packet passes
// through it.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// exitFailed is the status when a command was not run because its network
// could not be set up, as `docker run` and env(1) use it.
const exitFailed = 125

const usage = `usage: htc-ccb-vpn plugin [-socket PATH] [-plugin-socket PATH]
       htc-ccb-vpn exec [-socket PATH] [-label TEXT] -- COMMAND [ARGS...]

plugin serves the Docker network driver "htc-ccb-vpn".
exec runs COMMAND in a network of its own.
`

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	mode := ""
	if len(args) > 0 {
		mode, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("htc-ccb-vpn "+mode, flag.ContinueOnError)
	socket := fs.String("socket", env("HTC_CCB_VPN_SOCKET", vpnwire.DefaultSocket), "htc-ccb's VPN socket, its CCB_VPN_SOCKET (environment: HTC_CCB_VPN_SOCKET)")
	var err error
	switch mode {
	case "plugin":
		pluginSocket := fs.String("plugin-socket", env("HTC_CCB_VPN_PLUGIN_SOCKET", defaultPluginSocket), "where Docker finds the plugin (environment: HTC_CCB_VPN_PLUGIN_SOCKET)")
		if fs.Parse(args) != nil {
			return exitFailed
		}
		if fs.NArg() > 0 {
			err = fmt.Errorf("plugin takes no arguments: %q", fs.Args())
			break
		}
		err = runPlugin(*socket, *pluginSocket)
	case "exec":
		label := fs.String("label", env("HTC_CCB_VPN_LABEL", ""), "what the broker's log calls the session; the command's name by default (environment: HTC_CCB_VPN_LABEL)")
		if fs.Parse(args) != nil {
			return exitFailed
		}
		if fs.NArg() == 0 {
			err = errors.New("exec needs a command")
			break
		}
		var status int
		if status, err = runExec(*socket, *label, fs.Args()); err == nil {
			return status
		}
	case execChildMode:
		err = execChild(args) // returns only if it fails
	default:
		fmt.Fprint(os.Stderr, usage)
		return exitFailed
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "htc-ccb-vpn:", err)
		var status *exitStatus
		if errors.As(err, &status) {
			return status.code
		}
		return exitFailed
	}
	return 0
}

// exitStatus is an error to exit with a status of its own for.
type exitStatus struct {
	error
	code int
}

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
