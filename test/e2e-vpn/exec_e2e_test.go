//go:build vpne2e

package vpne2e

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

const launcher = dir + "/htc-ccb-vpn"

// execArgs are docker's for an unprivileged user in a container that is itself
// on "private", as an execution point is on its site's network. Docker's
// seccomp and AppArmor profiles keep users from making namespaces.
func execArgs(image, uid string) []string {
	return []string{"run", "--rm", "--user", uid, "--network", "private", "--device", "/dev/net/tun",
		"--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined",
		"-v", "/run/htc-ccb:/run/htc-ccb", "-v", dir + ":" + dir + ":ro", image}
}

func inExec(args ...string) (string, error) {
	return docker(append(append(execArgs(alpine, "1000:1000"), launcher, "exec", "--"), args...)...)
}

func status(err error) int {
	var e *exec.ExitError
	if errors.As(err, &e) {
		return e.ExitCode()
	}
	if err != nil {
		return -1
	}
	return 0
}

func TestExecFetchByName(t *testing.T) {
	out, err := inExec("sh", "-c", fetch(webName))
	wantFetch(t, out, err)
	out, err = docker(append(execArgs(python, "1000:1000"), launcher, "exec", "--", "python3", "-c",
		"import urllib.request as u; print(u.urlopen('http://"+webName+"/', timeout=5).read().decode())")...)
	wantFetch(t, out, err)
}

// The command has the tunnel and nothing of the network around it.
func TestExecOnlyInterface(t *testing.T) {
	out, err := inExec("sh", "-c", listInterfaces+"; ip -4 route; cat /etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "lo\ncondor0\ndefault via ") || !strings.Contains(out, "dev condor0") {
		t.Errorf("interfaces and routes: %s", out)
	}
	if strings.Count(out, "nameserver") != 1 {
		t.Errorf("resolv.conf: %s", out)
	}
}

func TestExecPrivateRefused(t *testing.T) {
	// Outside exec the same container does reach its own network.
	out, err := docker(append(execArgs(alpine, "1000:1000"), "sh", "-c", fetch(privateAddr))...)
	if err != nil || !strings.HasPrefix(out, "hello 10.88.0.") {
		t.Fatalf("the container cannot reach %s: %q %v", privateAddr, out, err)
	}
	out, err = inExec("sh", "-c", unreachable(privateAddr, "10.88.0.1", exitPrivate, "172.17.0.1", "169.254.169.254", "127.0.0.11"))
	if err != nil || strings.Contains(out, "REACHED") {
		t.Errorf("%v\n%s", err, out)
	}
}

// The command is the user who ran it, and cannot change its network.
func TestExecUnprivileged(t *testing.T) {
	out, err := inExec("sh", "-c", "id -u; id -g; grep -E 'Cap|NoNewPrivs' /proc/self/status; "+
		"ip link set condor0 down && echo CHANGED; ip route del default && echo CHANGED; "+
		"umount /etc/resolv.conf && echo CHANGED; ls -l /proc/self/fd | grep -i socket; true")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "1000\n1000\n") || !strings.Contains(out, "NoNewPrivs:\t1") ||
		strings.Contains(out, "CHANGED") || strings.Contains(out, "socket:") {
		t.Error(out)
	}
	for line := range strings.Lines(out) {
		if name, set, ok := strings.Cut(strings.TrimSpace(line), ":\t"); ok && strings.HasPrefix(name, "Cap") && strings.Trim(set, "0") != "" {
			t.Errorf("%s is %s", name, set)
		}
	}
}

func TestExecStatus(t *testing.T) {
	for _, c := range []struct {
		want int
		args []string
	}{
		{0, []string{"true"}},
		{7, []string{"sh", "-c", "exit 7"}},
		{128 + 15, []string{"sh", "-c", "kill -TERM $$"}},
		{126, []string{"/etc/passwd"}},
		{127, []string{"no-such-command"}},
	} {
		if _, err := inExec(c.args...); status(err) != c.want {
			t.Errorf("%q: %v; want status %d", c.args, err, c.want)
		}
	}
}

// A command whose network cannot be made is not run.
func TestExecNotRun(t *testing.T) {
	run := []string{"-c", "echo RAN"}
	for name, args := range map[string][]string{
		"no broker":                        append(execArgs(alpine, "1000:1000"), append([]string{launcher, "exec", "-socket", "/run/htc-ccb/none", "--", "sh"}, run...)...),
		"a user the broker does not serve": append(execArgs(alpine, "1001:1001"), append([]string{launcher, "exec", "--", "sh"}, run...)...),
		"no tun device": {"run", "--rm", "--user", "1000:1000", "--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined",
			"-v", "/run/htc-ccb:/run/htc-ccb", "-v", dir + ":" + dir + ":ro", alpine, launcher, "exec", "--", "sh", "-c", "echo RAN"},
		"no namespaces": {"run", "--rm", "--user", "1000:1000", "--device", "/dev/net/tun",
			"-v", "/run/htc-ccb:/run/htc-ccb", "-v", dir + ":" + dir + ":ro", alpine, launcher, "exec", "--", "sh", "-c", "echo RAN"},
	} {
		out, err := docker(args...)
		if status(err) != 125 || strings.Contains(out, "RAN") {
			t.Errorf("%s: %q, %v", name, out, err)
		}
		t.Logf("%s: %v", name, err)
	}
}

// HTCondor asks a file transfer plugin what it does when the daemon starts,
// whether or not there is a broker.
func TestExecDescribe(t *testing.T) {
	plugin := "#!/bin/sh\necho args \"$@\"; " + listInterfaces
	out, err := docker(append(execArgs(alpine, "1001:1001"), "sh", "-c",
		"printf '%s\\n' \"$0\" >/tmp/plugin; chmod +x /tmp/plugin; exec "+launcher+" exec -socket /none -- /tmp/plugin -classad", plugin)...)
	if err != nil || strings.TrimSpace(out) != "args -classad" {
		t.Errorf("%q, %v", out, err)
	}
}

// startExec leaves script, which says when it has started, running under exec.
func startExec(t *testing.T, name, script string) {
	t.Helper()
	args := execArgs(alpine, "1000:1000")
	args = append([]string{"run", "-d", "--init", "--name", name}, args[2:]...)
	mustDocker(t, append(args, "sh", "-c", launcher+" exec -- sh -c '"+script+"'; echo ended $?; sleep 600")...)
	t.Cleanup(func() { _, _ = docker("rm", "-f", "-v", name) })
	eventually(t, "the command to start", func() error {
		if out, _ := docker("logs", name); !strings.Contains(out, "started") {
			return fmt.Errorf("logs: %s", out)
		}
		return nil
	})
}

// Killing exec ends the command, and takes the network from whatever the
// command left running.
func TestExecKilled(t *testing.T) {
	startExec(t, "killed", "setsid sh -c \"while sleep 1; do "+fetch(webAddr)+" >/dev/null && echo fetched || echo failed; done\" & echo started; exec sleep 601")
	eventually(t, "a fetch", func() error {
		if out := mustDocker(t, "logs", "killed"); !strings.Contains(out, "fetched") {
			return errors.New(out)
		}
		return nil
	})
	mustDocker(t, "exec", "killed", "pkill", "-KILL", "-f", "^"+launcher+" exec --")
	eventually(t, "the command to end and the network to go", func() error {
		out := mustDocker(t, "logs", "killed")
		if !strings.Contains(out, "ended 137") || !strings.HasSuffix(strings.TrimSpace(out), "failed") {
			return errors.New(out)
		}
		return nil
	})
	if out, _ := docker("exec", "killed", "pgrep", "-f", "^sleep 601"); out != "" {
		t.Errorf("the command still runs: %s", out)
	}
}

// Without its broker a command has no network, and no other in its place.
func TestExecBrokerGone(t *testing.T) {
	startExec(t, "stranded", "echo started; while test -e /proc/self/net/dev && grep -q condor0 /proc/self/net/dev; do sleep 1; done; "+
		fetch(privateAddr)+" && echo REACHED; "+fetch(webAddr)+" && echo REACHED; exit 9")
	mustDocker(t, "rm", "-f", "broker")
	defer func() {
		if err := startBroker(); err != nil {
			t.Error(err)
		}
		eventually(t, "a new command", func() error { _, err := inExec("sh", "-c", fetch(webName)); return err })
	}()
	eventually(t, "the command to end", func() error {
		if out := mustDocker(t, "logs", "stranded"); !strings.Contains(out, "ended 9") {
			return errors.New(out)
		}
		return nil
	})
	if out := mustDocker(t, "logs", "stranded"); strings.Contains(out, "REACHED") {
		t.Error(out)
	}
}

// Many at once, as file transfers are.
func TestExecMany(t *testing.T) {
	out, err := docker(append(execArgs(alpine, "1000:1000"), "sh", "-c",
		"for i in $(seq 50); do "+launcher+" exec -- "+fetch(webName)+" & done; wait")...)
	if err != nil || strings.Count(out, greeting+" ") != 50 {
		t.Errorf("%d of 50 fetched: %v", strings.Count(out, greeting+" "), err)
	}
}
