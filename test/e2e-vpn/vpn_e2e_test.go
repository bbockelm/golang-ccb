//go:build vpne2e

// Package vpne2e runs jobs on the network an htc-ccb carries to its exit, with
// the real parts: Docker, the htc-ccb-vpn network driver in a container with
// the privileges its documentation gives, a broker, a WebSocket carrier, and an
// exit broker on the far side of it.
//
// run.sh runs it as root in a container with a Docker of its own. Every test
// runs or fails: there is nothing to skip.
package vpne2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/htcondor/cedar/security"
)

// The networks. The exit and the broker share "wan", which only they are on.
// "public" stands for the Internet: the exit's default policy allows its
// addresses, as it would any. "private" is a network the exit is also on.
const (
	exitPublic  = "11.77.0.2"
	webAddr     = "11.77.0.10"
	dnsAddr     = "11.77.0.53"
	deniedAddr  = "11.77.0.66" // a web server on the exit's deny-list
	exitPrivate = "10.88.0.2"
	privateAddr = "10.88.0.10"
	webName     = "web.example.test"
	gateway     = "10.77.0.1"

	alpine = "alpine:3.22"
	python = "python:3.13-slim" // resolves names with glibc

	dir = "/e2e" // the binaries, in this container
	me  = dir + "/vpn-e2e"

	greeting = "hello " + exitPublic // what the web server says to the exit
)

func TestMain(m *testing.M) {
	if role := os.Getenv(roleVariable); role != "" {
		runRole(role)
	}
	if _, err := os.Stat(dir + "/htc-ccb-vpn"); err != nil {
		fmt.Fprintln(os.Stderr, "vpn e2e: run this with test/e2e-vpn/run.sh")
		os.Exit(2)
	}
	if err := setUp(); err != nil {
		fmt.Fprintln(os.Stderr, "vpn e2e: setting up:", err)
		dumpLogs()
		os.Exit(1)
	}
	code := m.Run()
	if code != 0 {
		dumpLogs()
	}
	os.Exit(code)
}

// command runs a program for at most a minute and returns its output.
func command(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	err := cmd.Run()
	if err != nil {
		err = fmt.Errorf("%s: %w: %s%s", strings.Join(args, " "), err, out.String(), errs.String())
	}
	return out.String(), err
}

func docker(args ...string) (string, error) { return command(append([]string{"docker"}, args...)...) }

func mustDocker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := docker(args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func waitUntil(timeout time.Duration, ok func() error) error {
	deadline := time.Now().Add(timeout)
	for {
		err := ok()
		if err == nil || time.Now().After(deadline) {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func eventually(t *testing.T, what string, ok func() error) {
	t.Helper()
	if err := waitUntil(time.Minute, ok); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// dockerd is the daemon under test.
var dockerd *exec.Cmd

func startDocker(args ...string) error {
	log, err := os.OpenFile(dir+"/dockerd.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = log.Close() }()
	dockerd = exec.Command("dockerd-entrypoint.sh", append([]string{"dockerd", "--host=unix:///var/run/docker.sock"}, args...)...)
	dockerd.Env = append(os.Environ(), "DOCKER_TLS_CERTDIR=")
	dockerd.Stdout, dockerd.Stderr = log, log
	if err := dockerd.Start(); err != nil {
		return err
	}
	return waitUntil(2*time.Minute, func() error { _, err := docker("info"); return err })
}

func stopDocker(sig syscall.Signal) error {
	_, _ = command("pkill", fmt.Sprintf("-%d", sig), "-x", "dockerd")
	done := make(chan struct{})
	go func() { _ = dockerd.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(time.Minute):
		return fmt.Errorf("dockerd did not stop")
	}
}

const pool = "pool.test"

const brokerConfig = `LOG = /tmp
LOCK = /tmp
RUN = /tmp
SEC_DEFAULT_AUTHENTICATION = REQUIRED
SEC_DEFAULT_AUTHENTICATION_METHODS = IDTOKENS
SEC_DEFAULT_ENCRYPTION = REQUIRED
SEC_DEFAULT_INTEGRITY = REQUIRED
TRUST_DOMAIN = ` + pool + `
ALLOW_DAEMON = ep@` + pool + `
CCB_LIMIT_ASN_DOWNLOAD = false
CONDOR_IDS = 64.64
`

const exitConfig = brokerConfig + `
SEC_TOKEN_POOL_SIGNING_KEY_FILE = ` + dir + `/keys/POOL
CCB_CARRIER_LISTEN = ws://0.0.0.0:8080/ccb/tunnel
CCB_OUTBOUND_PROXY = true
CCB_OUTBOUND_TARGET_ALLOWLIST = 192.0.2.1
CCB_VPN_EXIT = true
CCB_VPN_ALLOW = ep@` + pool + `
CCB_VPN_TARGET_DENYLIST = ` + deniedAddr + `, 2001:db8::/32
`

const localConfig = brokerConfig + `
SEC_TOKEN_DIRECTORY = ` + dir + `/tokens
CCB_OUTBOUND_NEXT_HOP = ws://exit:8080/ccb/tunnel
CCB_VPN_SOCKET = /run/htc-ccb/vpn.sock
CCB_VPN_USERS = root, 1000
CCB_VPN_DNS = ` + dnsAddr + `
`

func setUp() error {
	if err := startDocker(); err != nil {
		return err
	}
	for name, text := range map[string]string{"exit.conf": exitConfig, "local.conf": localConfig} {
		if err := os.WriteFile(dir+"/"+name, []byte(text), 0o644); err != nil {
			return err
		}
	}
	if err := writeCredentials(); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"pull", "-q", alpine}, {"pull", "-q", python},
		{"network", "create", "--subnet", "11.77.0.0/24", "public"},
		{"network", "create", "--subnet", "10.88.0.0/24", "private"},
		{"network", "create", "wan"},
		{"create", "--name", "exit", "--network", "wan", "-v", dir + ":" + dir + ":ro", "-e", "CONDOR_CONFIG=" + dir + "/exit.conf",
			alpine, dir + "/htc-ccb", "-listen", ":9618", "-public", exitPublic + ":9618"},
		{"network", "connect", "--ip", exitPublic, "public", "exit"},
		{"network", "connect", "--ip", exitPrivate, "private", "exit"},
		{"start", "exit"},
		{"run", "-d", "--name", "web", "--network", "public", "--ip", webAddr, "-v", dir + ":" + dir + ":ro", "-e", roleVariable + "=web", alpine, me},
		{"run", "-d", "--name", "denied", "--network", "public", "--ip", deniedAddr, "-v", dir + ":" + dir + ":ro", "-e", roleVariable + "=web", alpine, me},
		{"run", "-d", "--name", "dns", "--network", "public", "--ip", dnsAddr, "-v", dir + ":" + dir + ":ro", "-e", roleVariable + "=dns", alpine, me},
		{"run", "-d", "--name", "secret", "--network", "private", "--ip", privateAddr, "-v", dir + ":" + dir + ":ro", "-e", roleVariable + "=web", alpine, me},
	} {
		if _, err := docker(args...); err != nil {
			return err
		}
	}
	if err := startBroker(); err != nil {
		return err
	}
	if err := startPlugin(); err != nil {
		return err
	}
	_, err := docker("network", "create", "-d", "htc-ccb-vpn", "--subnet", "10.77.0.0/24", "--gateway", gateway, "jobs")
	return err
}

// writeCredentials makes the pool's signing key, for the exit, and a token of
// it, for the broker.
func writeCredentials() error {
	for _, d := range []string{"keys", "tokens"} {
		if err := os.Mkdir(dir+"/"+d, 0o700); err != nil {
			return err
		}
	}
	if err := security.GeneratePoolSigningKey(dir + "/keys/POOL"); err != nil {
		return err
	}
	now := time.Now().Unix()
	token, err := security.GenerateJWT(dir+"/keys", "POOL", "ep@"+pool, pool, now, now+86400, nil)
	if err != nil {
		return err
	}
	file := dir + "/tokens/pool"
	// The broker reads it once it is the CONDOR_IDS user.
	return errors.Join(os.WriteFile(file, []byte(token+"\n"), 0o600), os.Chown(file, 64, 64), os.Chown(dir+"/tokens", 64, 64))
}

func startBroker() error {
	_, err := docker("run", "-d", "--name", "broker", "--network", "wan", "-v", "/run/htc-ccb:/run/htc-ccb",
		"-v", dir+":"+dir+":ro", "-e", "CONDOR_CONFIG="+dir+"/local.conf",
		alpine, dir+"/htc-ccb", "-listen", ":9618", "-public", "broker:9618")
	return err
}

func startPlugin() error {
	if _, err := docker("run", "-d", "--name", "plugin", "--network", "host",
		"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "DAC_OVERRIDE", "--device", "/dev/net/tun",
		"-v", "/run/docker/plugins:/run/docker/plugins", "-v", "/run/htc-ccb:/run/htc-ccb",
		"-v", dir+":"+dir+":ro", alpine, dir+"/htc-ccb-vpn", "plugin"); err != nil {
		return err
	}
	return waitUntil(time.Minute, func() error { _, err := os.Stat("/run/docker/plugins/htc-ccb-vpn.sock"); return err })
}

func dumpLogs() {
	for _, c := range []string{"plugin", "dns", "broker", "exit"} {
		out, _ := exec.Command("docker", "logs", "--tail", "60", c).CombinedOutput()
		more, _ := exec.Command("docker", "exec", c, "tail", "-n", "40", "/tmp/CcbLog").Output()
		out = append(out, more...)
		fmt.Printf("==== %s\n%s\n", c, out)
	}
	out, _ := exec.Command("tail", "-n", "15", dir+"/dockerd.log").CombinedOutput()
	fmt.Printf("==== dockerd\n%s\n", out)
}

// job runs a shell command in a container on the jobs' network.
func job(script string) (string, error) {
	return docker("run", "--rm", "--network", "jobs", "--dns", gateway, alpine, "sh", "-c", script)
}

func fetch(where string) string { return "wget -qO- -T 5 http://" + where + "/" }

func wantFetch(t *testing.T, out string, err error) {
	t.Helper()
	if err != nil || !strings.HasPrefix(out, greeting+" ") {
		t.Errorf("got %q, %v; want the web server to see the exit", out, err)
	}
}
