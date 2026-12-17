//go:build vpne2e

package vpne2e

import (
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPluginFetchByName(t *testing.T) {
	out, err := job(fetch(webName))
	wantFetch(t, out, err)
	// And with glibc, which asks for both address families at once.
	out, err = docker("run", "--rm", "--network", "jobs", "--dns", gateway, python, "python3", "-c",
		"import urllib.request as u; print(u.urlopen('http://"+webName+"/', timeout=5).read().decode())")
	wantFetch(t, out, err)
}

// Some kernels put interfaces that are down and lead nowhere (tunl0, sit0) in
// every namespace, so it is those that are up that count.
const listInterfaces = "ip -o link show up | awk -F '[ :@]+' '{print $2}'"

// The job has one interface besides the loopback, and one route, which is
// through it.
func TestPluginOnlyInterface(t *testing.T) {
	out, err := job(listInterfaces + "; ip -4 route; ip -4 addr show condor0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "lo\ncondor0\ndefault") {
		t.Errorf("interfaces: %s", out)
	}
	if !strings.Contains(out, "default via "+gateway+" dev condor0") || !strings.Contains(out, "inet 10.77.0.") {
		t.Errorf("addresses and routes: %s", out)
	}
}

// unreachable is a script that fails if any of the addresses answers on port.
func unreachable(addrs ...string) string {
	var b strings.Builder
	for _, a := range addrs {
		fmt.Fprintf(&b, "if wget -qO- -T 3 http://%s/; then echo REACHED %s; fi\n", a, a)
	}
	return b.String()
}

// A job reaches nothing private: not what the exit can reach, not the brokers
// and not this host.
func TestPluginPrivateRefused(t *testing.T) {
	if out := mustDocker(t, "exec", "exit", "sh", "-c", fetch(privateAddr)); !strings.HasPrefix(out, "hello "+exitPrivate) {
		t.Fatalf("the exit itself cannot reach %s: %q", privateAddr, out)
	}
	// 11.77.0.1 is this host's too, but to the exit it is as public as the
	// web server's.
	host, err := command("sh", "-c", "ip -4 -o addr | awk '{print $4}' | cut -d/ -f1 | grep -v ^11.77.")
	if err != nil {
		t.Fatal(err)
	}
	// A web server on every address of this host, for the jobs to miss.
	if _, err := docker("run", "-d", "--name", "hostweb", "--network", "host", "-v", dir+":"+dir+":ro", "-e", roleVariable+"=web", alpine, me); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = docker("rm", "-f", "hostweb") }()
	eventually(t, "the web server on this host", func() error {
		_, err := command("wget", "-qO-", "http://127.0.0.1/")
		return err
	})
	addrs := append(strings.Fields(host), privateAddr, exitPrivate, exitPublic+":8080", exitPublic+":9618",
		gateway, "10.77.0.2:81", "169.254.169.254", "100.64.0.1", "0.0.0.0")
	out, err := job(unreachable(addrs...))
	if err != nil || strings.Contains(out, "REACHED") {
		t.Errorf("%v\n%s", err, out)
	}
}

// The exit refuses jobs port 25, at an address they otherwise reach. It looks
// to them like any refusal: the connection fails at once.
func TestPluginMailRefused(t *testing.T) {
	if out := mustDocker(t, "exec", "exit", "sh", "-c", fetch(webAddr+":25")); !strings.HasPrefix(out, greeting) {
		t.Fatalf("the exit itself cannot reach port 25: %q", out)
	}
	out, err := job(fetch(webAddr) + "; " + fetch(webAddr+":25") + " 2>&1; " + fetch("10.88.0.10") + " 2>&1; true")
	wantFetch(t, out, err)
	if strings.Count(out, greeting) != 1 || strings.Count(out, "Connection refused") != 2 {
		t.Errorf("got %s", out)
	}
}

// What is on the exit's deny-list is refused, as a blocked port is, though it
// is as public as the web server.
func TestPluginDeniedRefused(t *testing.T) {
	if out := mustDocker(t, "exec", "exit", "sh", "-c", fetch(deniedAddr)); !strings.HasPrefix(out, greeting) {
		t.Fatalf("the exit itself cannot reach %s: %q", deniedAddr, out)
	}
	out, err := job(fetch(webAddr) + "; " + fetch(deniedAddr) + " 2>&1; true")
	wantFetch(t, out, err)
	if strings.Count(out, greeting) != 1 || strings.Count(out, "Connection refused") != 1 {
		t.Errorf("got %s", out)
	}
}

// Every lookup leaves from the exit. A container whose lookups would not is
// not started.
func TestPluginDNS(t *testing.T) {
	for i, server := range []string{gateway, "192.168.1.1", webAddr} {
		name := fmt.Sprintf("lookup%d.example.test", i)
		_, _ = docker("run", "--rm", "--network", "jobs", "--dns", server, alpine, "nslookup", name)
		log, err := command("sh", "-c", "docker logs dns 2>&1 | grep "+name)
		if err != nil && server != webAddr { // which is no resolver
			t.Errorf("with --dns %s the lookup did not reach the resolver: %v", server, err)
		}
		for line := range strings.Lines(log) {
			if !strings.Contains(line, "from "+exitPublic+":") {
				t.Errorf("a lookup came from elsewhere: %s", line)
			}
		}
	}
	for _, args := range [][]string{nil, {"--dns", "127.0.0.1"}} {
		args = append(append([]string{"run", "--rm", "--network", "jobs"}, args...), alpine, "true")
		if _, err := docker(args...); err == nil || !strings.Contains(err.Error(), "use --dns "+gateway) {
			t.Errorf("%v: %v", args, err)
		}
	}
	// A name that does not exist is so for both families.
	if out, err := job("nslookup nothing.example.test"); err == nil || !strings.Contains(err.Error(), "NXDOMAIN") {
		t.Errorf("a missing name: %s %v", out, err)
	}
}

func TestPluginUDP(t *testing.T) {
	out, err := docker("run", "--rm", "--network", "jobs", "--dns", gateway, python, "python3", "-c", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.connect(("`+webAddr+`", 7))
for size in (1, 1400, 30000):
    s.send(b"x" * size)
    assert len(s.recv(65536)) == size
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.connect(("`+webAddr+`", 9))
s.send(b"x")
try:
    s.recv(1)
except TimeoutError:
    print("no answer from a closed port")
print("done")`)
	if err != nil || !strings.Contains(out, "done") {
		t.Errorf("%v: %s", err, out)
	}
}

func TestPluginTransfers(t *testing.T) {
	const size = 200 << 20
	out, err := docker("run", "--rm", "--network", "jobs", "--dns", gateway, python, "python3", "-c", fmt.Sprintf(`
import urllib.request as u
url, size = "http://%s/", %d
n = 0
with u.urlopen(url + "bytes/%%d" %% size, timeout=30) as r:
    while b := r.read(1 << 20): n += len(b)
print(n)
print(u.urlopen(url, data=bytes(size), timeout=30).read().decode())`, webName, size))
	if want := fmt.Sprintf("%d\nreceived %d\n\n", size, size); err != nil || out != want {
		t.Errorf("got %q, %v; want %q", out, err, want)
	}
	// Many at once, from several containers, with the same addresses in use
	// on every network.
	done := make(chan error)
	for range 5 {
		go func() {
			out, err := job(`for i in $(seq 40); do wget -qO- -T 20 http://` + webName + `/ & done; wait`)
			if n := strings.Count(out, greeting); err == nil && n != 40 {
				err = fmt.Errorf("%d of 40 fetches worked", n)
			}
			done <- err
		}()
	}
	for range 5 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

func TestPluginPublishedPortRefused(t *testing.T) {
	_, err := docker("run", "--rm", "--network", "jobs", "-p", "8099:80", alpine, "true")
	if err == nil || !strings.Contains(err.Error(), "ports cannot be published") {
		t.Errorf("publishing a port: %v", err)
	}
}

// startJob starts a container that stays.
func startJob(t *testing.T, name string) {
	t.Helper()
	mustDocker(t, "run", "-d", "--init", "--name", name, "--network", "jobs", "--dns", gateway, alpine, "sleep", "100000")
	t.Cleanup(func() { _, _ = docker("rm", "-f", name) })
}

func fetchFrom(name string) error {
	out, err := docker("exec", name, "sh", "-c", fetch(webName))
	if err == nil && !strings.HasPrefix(out, greeting) {
		err = fmt.Errorf("got %q", out)
	}
	return err
}

// wantNoLeftovers checks that no interface is left on the host.
func wantNoLeftovers(t *testing.T) {
	t.Helper()
	eventually(t, "the host side to be clean", func() error {
		out, err := command("sh", "-c", "ls /sys/class/net | grep ^ccb")
		if err == nil {
			return fmt.Errorf("interfaces left: %s", out)
		}
		return nil
	})
}

func TestPluginBrokerRestart(t *testing.T) {
	startJob(t, "survivor")
	if err := fetchFrom("survivor"); err != nil {
		t.Fatal(err)
	}
	mustDocker(t, "rm", "-f", "broker")

	// Without a broker no job starts, and the one running has no network.
	_, err := job("true")
	if err == nil || !strings.Contains(err.Error(), "htc-ccb is not serving") {
		t.Errorf("starting a job with no broker: %v", err)
	}
	if fetchFrom("survivor") == nil {
		t.Error("the job has a network with no broker")
	}

	if err := startBroker(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the job's network to come back", func() error { return fetchFrom("survivor") })
	wantNoLeftovers(t)
}

// When the plugin dies the job is left with no network, rather than another,
// and the networks made before work with the next plugin.
func TestPluginKilled(t *testing.T) {
	startJob(t, "orphan")
	if err := fetchFrom("orphan"); err != nil {
		t.Fatal(err)
	}
	mustDocker(t, "rm", "-f", "plugin") // SIGKILL
	eventually(t, "the job's interface to go", func() error {
		if out := mustDocker(t, "exec", "orphan", "sh", "-c", listInterfaces); strings.TrimSpace(out) != "lo" {
			return fmt.Errorf("interfaces: %s", out)
		}
		return nil
	})
	out, err := docker("exec", "orphan", "sh", "-c", unreachable(webAddr, privateAddr, "172.17.0.1"))
	if err != nil || strings.Contains(out, "REACHED") {
		t.Errorf("%v %s", err, out)
	}
	if _, err := job("true"); err == nil {
		t.Error("a job started with no plugin")
	}

	if err := startPlugin(); err != nil {
		t.Fatal(err)
	}
	out, err = job(fetch(webName))
	wantFetch(t, out, err)
	if fetchFrom("orphan") == nil {
		t.Error("a job whose interface is gone has a network")
	}
	mustDocker(t, "restart", "-t", "1", "orphan")
	if err := fetchFrom("orphan"); err != nil {
		t.Errorf("after restarting the container: %v", err)
	}
	mustDocker(t, "rm", "-f", "orphan")
	wantNoLeftovers(t)
}

// Docker restarted: with live-restore the containers, the plugin among them,
// outlive it; without, they are started again by their restart policies.
func TestPluginDockerRestart(t *testing.T) {
	for _, c := range []string{"exit", "web", "dns", "secret", "broker", "plugin"} {
		mustDocker(t, "update", "--restart", "always", c)
	}
	startJob(t, "job")
	mustDocker(t, "update", "--restart", "always", "job")

	restart := func(sig syscall.Signal, args ...string) {
		t.Helper()
		if err := stopDocker(sig); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := startDocker(args...); err != nil {
			t.Fatal(err)
		}
		t.Logf("docker was back in %s", time.Since(start).Round(time.Second))
		eventually(t, "a new job", func() error { _, err := job(fetch(webName)); return err })
		eventually(t, "the job from before", func() error { return fetchFrom("job") })
	}
	restart(syscall.SIGTERM)
	restart(syscall.SIGKILL)
	restart(syscall.SIGTERM, "--live-restore")
	// From here the plugin stays up while Docker is gone.
	before := mustDocker(t, "inspect", "-f", "{{.State.StartedAt}}", "plugin", "job")
	restart(syscall.SIGTERM, "--live-restore")
	restart(syscall.SIGKILL, "--live-restore")
	if after := mustDocker(t, "inspect", "-f", "{{.State.StartedAt}}", "plugin", "job"); after != before {
		t.Errorf("the containers did not stay up: started %s, before that %s", after, before)
	}
	mustDocker(t, "rm", "-f", "job")
	wantNoLeftovers(t)
}
