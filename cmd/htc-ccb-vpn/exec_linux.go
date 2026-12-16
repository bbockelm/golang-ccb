package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/bbockelm/golang-ccb/vpn/vpnwire"
)

// exec runs a command in user, mount and network namespaces of its own, which
// any user may make. The network one starts empty, and the tun made in it is
// its only way out.
//
// It takes two processes, as a multi-threaded one cannot enter a user
// namespace. The parent stays outside, holding the connection that keeps the
// broker's session, and waits; the child, execChild, sets the namespaces up
// and becomes the command.

// execChildMode is the mode of the child, for the parent's use only.
const execChildMode = "exec-child"

// sessionFD is the parent's connection to the broker in the child.
const sessionFD = 3

// A file transfer plugin asked with this argument alone describes itself.
const describeArg = "-classad"

func runExec(socket, label string, command []string) (status int, err error) {
	path, err := exec.LookPath(command[0])
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return 0, &exitStatus{err, 126}
		}
		return 0, &exitStatus{err, 127}
	}
	if label == "" {
		label = filepath.Base(path)
	}
	self, err := namespaces()
	if err != nil {
		return 0, err
	}
	cmd := &exec.Cmd{
		Path:  "/proc/self/exe",
		Args:  append([]string{os.Args[0], execChildMode, self, label, path}, command...),
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		SysProcAttr: &syscall.SysProcAttr{
			Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNET | unix.CLONE_NEWNS,
			// The command is the same user inside as outside, so it owns its
			// files, and no other user exists there.
			UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
			AmbientCaps: []uintptr{unix.CAP_NET_ADMIN, unix.CAP_SYS_ADMIN, unix.CAP_SETPCAP},
			Pdeathsig:   syscall.SIGKILL,
		},
	}
	// Describing itself needs no network, so a plugin does that with none,
	// whether or not there is a broker.
	if len(command) != 2 || command[1] != describeArg {
		c, err := dialBroker(socket)
		if err != nil {
			return 0, err
		}
		defer func() { _ = c.Close() }()
		f, err := c.File()
		if err != nil {
			return 0, err
		}
		defer func() { _ = f.Close() }()
		cmd.ExtraFiles = []*os.File{f}
	}

	// Pdeathsig follows the thread that starts the child, not the process.
	runtime.LockOSThread()
	signals := make(chan os.Signal, 16)
	signal.Notify(signals, unix.SIGHUP, unix.SIGINT, unix.SIGQUIT, unix.SIGTERM, unix.SIGUSR1, unix.SIGUSR2)
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("making the command's namespaces: %w (does this host let users make user namespaces?)", err)
	}
	go func() {
		for s := range signals {
			_ = cmd.Process.Signal(s)
		}
	}()
	if err := cmd.Wait(); err != nil && cmd.ProcessState == nil {
		return 0, err
	}
	if ws := cmd.ProcessState.Sys().(syscall.WaitStatus); ws.Signaled() {
		return 128 + int(ws.Signal()), nil
	}
	return cmd.ProcessState.ExitCode(), nil
}

// namespaces names the namespaces this process is in.
func namespaces() (string, error) {
	var all string
	for _, ns := range []string{"user", "net", "mnt"} {
		s, err := os.Readlink("/proc/self/ns/" + ns)
		if err != nil {
			return "", err
		}
		all += s
	}
	return all, nil
}

// execChild makes the network and becomes the command. args are the parent's
// namespaces, the session's label, the command's path and its arguments.
func execChild(args []string) error {
	// Capabilities and the parent-death signal belong to a thread, and the
	// one that calls exec is the one that counts.
	runtime.LockOSThread()
	if len(args) < 4 {
		return errors.New(execChildMode + " is not for direct use")
	}
	outside, label, path, command := args[0], args[1], args[2], args[3:]
	// What follows would change the host itself.
	if here, err := namespaces(); err != nil || !disjoint(here, outside) {
		return errors.New("not in namespaces of its own")
	}
	parent := os.Getppid()

	if len(command) != 2 || command[1] != describeArg {
		if err := connect(label); err != nil {
			return err
		}
	}
	if err := hideResolvers(); err != nil {
		return err
	}
	if err := dropPrivileges(); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGKILL), 0, 0, 0); err != nil {
		return err
	}
	if os.Getppid() != parent {
		return errors.New("htc-ccb-vpn was killed")
	}
	if err := unix.Exec(path, command, os.Environ()); err != nil {
		return &exitStatus{fmt.Errorf("running %s: %w", path, err), 126}
	}
	return nil
}

// disjoint reports whether two results of namespaces share none.
func disjoint(a, b string) bool {
	as, bs := splitNamespaces(a), splitNamespaces(b)
	if len(as) != 3 || len(bs) != 3 {
		return false
	}
	for i := range as {
		if as[i] == bs[i] {
			return false
		}
	}
	return true
}

func splitNamespaces(s string) (out []string) {
	for s != "" {
		i := 0
		for i < len(s) && s[i] != ']' {
			i++
		}
		if i == len(s) {
			return nil
		}
		out, s = append(out, s[:i+1]), s[i+1:]
	}
	return out
}

// inheritedConn is the unix socket passed to this process as fd.
func inheritedConn(fd uintptr) (*net.UnixConn, error) {
	f := os.NewFile(fd, "htc-ccb")
	defer func() { _ = f.Close() }()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, fmt.Errorf("the connection to htc-ccb: %w", err)
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, errors.New("the connection to htc-ccb is not a unix socket")
	}
	return u, nil
}

// connect makes the interface, opens the session over the parent's
// connection, and points the command's resolver at the gateway.
func connect(label string) error {
	c, err := inheritedConn(sessionFD)
	if err != nil {
		return err
	}
	// The parent's copy is what keeps the session.
	defer func() { _ = c.Close() }()
	name := containerPrefix + "0"
	t, err := newTun(name)
	if err != nil {
		return err
	}
	defer func() { _ = t.Close() }()
	plan, err := vpnwire.Offer(c, vpnwire.Hello{Label: label}, t.fd(), offerTimeout)
	if err != nil {
		return err
	}
	if err := configure("lo", up); err != nil {
		return err
	}
	if err := t.setMTU(plan.MTU); err != nil {
		return err
	}
	if err := configure(name, setAddress(plan.Address), up); err != nil {
		return err
	}
	if err := addDefaultRoute(plan.Gateway); err != nil {
		return fmt.Errorf("routing through %s: %w", plan.Gateway, err)
	}
	// With no search domain: the host's would have every name looked up
	// under it, and without a "search" line one is made from the host name.
	return bindResolvConf("nameserver " + plan.DNS.String() + "\nsearch .\n")
}

// bindResolvConf has /etc/resolv.conf read as text, in this mount namespace.
func bindResolvConf(text string) error {
	fail := func(err error) error { return fmt.Errorf("pointing /etc/resolv.conf at the tunnel: %w", err) }
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fail(err)
	}
	// Opened first: what /etc/resolv.conf links to may be under the
	// directory covered next.
	target, err := unix.Open("/etc/resolv.conf", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = unix.Close(target) }()
	// A file system to hold the text, seen only here and only until the file
	// is bound.
	const scratch = "/tmp"
	if err := unix.Mount("tmpfs", scratch, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=64k,mode=0700"); err != nil {
		return fail(err)
	}
	src := scratch + "/resolv.conf"
	err = os.WriteFile(src, []byte(text), 0o644)
	if err == nil {
		err = unix.Mount(src, "/proc/self/fd/"+strconv.Itoa(target), "", unix.MS_BIND, "")
	}
	if uerr := unix.Unmount(scratch, unix.MNT_DETACH); err == nil {
		err = uerr
	}
	if err != nil {
		return fail(err)
	}
	return nil
}

// resolverSockets are how C libraries ask a service on the host to look names
// up, in place of /etc/resolv.conf. They are files, so a network namespace
// does not hide them.
var resolverSockets = []string{
	"/run/systemd/resolve/io.systemd.Resolve",
	"/run/nscd/socket", "/var/run/nscd/socket",
	"/run/avahi-daemon/socket", "/var/run/avahi-daemon/socket",
	"/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket",
}

// hideResolvers puts /dev/null in the place of each, so that nothing is looked
// up from the host.
func hideResolvers() error {
	for _, s := range resolverSockets {
		err := unix.Mount("/dev/null", s, "", unix.MS_BIND, "")
		if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
			return fmt.Errorf("hiding %s: %w", s, err)
		}
	}
	return nil
}

// dropPrivileges gives up every capability this thread has in its namespaces,
// and any way to gain one, so that the command cannot change its network.
func dropPrivileges() error {
	for c := uintptr(0); ; c++ {
		err := unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0)
		if errors.Is(err, unix.EINVAL) {
			break // past the last one this kernel has
		}
		if err != nil {
			return fmt.Errorf("dropping capabilities: %w", err)
		}
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fmt.Errorf("dropping capabilities: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("dropping capabilities: %w", err)
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var none [2]unix.CapUserData
	if err := unix.Capset(&hdr, &none[0]); err != nil {
		return fmt.Errorf("dropping capabilities: %w", err)
	}
	return nil
}
