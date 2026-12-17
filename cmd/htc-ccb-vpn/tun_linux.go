package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

// tun is an interface that carries bare IP packets. It lasts as long as a
// descriptor of it is open, wherever it has been moved.
type tun struct{ file int }

// makeTun makes an interface in this network namespace.
func makeTun(name string) (tunnel, error) {
	t, err := newTun(name)
	if err != nil {
		return nil, err
	}
	return t, nil
}

func newTun(name string) (*tun, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err == nil {
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("making the interface %s: %w", name, err)
	}
	return &tun{file: fd}, nil
}

func (t *tun) fd() int      { return t.file }
func (t *tun) Close() error { return unix.Close(t.file) }

func (t *tun) gone() bool {
	_, err := t.name()
	return errors.Is(err, unix.EBADFD)
}

// name is what the interface is called now.
func (t *tun) name() (string, error) {
	ifr, err := unix.NewIfreq("tun")
	if err == nil {
		err = unix.IoctlIfreq(t.file, unix.TUNGETIFF, ifr)
	}
	if err != nil {
		return "", err
	}
	return ifr.Name(), nil
}

// setMTU sets the MTU while the interface is in this network namespace.
func (t *tun) setMTU(mtu int) error {
	name, err := t.name()
	if err != nil {
		return err
	}
	return configure(name, func(sock int, ifr *unix.Ifreq) error {
		ifr.SetUint32(uint32(mtu))
		return unix.IoctlIfreq(sock, unix.SIOCSIFMTU, ifr)
	})
}

// configure calls each step with a socket to configure interfaces on and a
// request for the one named.
func configure(name string, steps ...func(sock int, ifr *unix.Ifreq) error) error {
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(sock) }()
	for _, step := range steps {
		ifr, err := unix.NewIfreq(name)
		if err != nil {
			return err
		}
		if err := step(sock, ifr); err != nil {
			return fmt.Errorf("configuring the interface %s: %w", name, err)
		}
	}
	return nil
}

func setAddress(addr netip.Prefix) func(int, *unix.Ifreq) error {
	return func(sock int, ifr *unix.Ifreq) error {
		if err := ifr.SetInet4Addr(addr.Addr().AsSlice()); err != nil {
			return err
		}
		if err := unix.IoctlIfreq(sock, unix.SIOCSIFADDR, ifr); err != nil {
			return err
		}
		mask := binary.BigEndian.AppendUint32(nil, ^uint32(0)<<(32-addr.Bits()))
		if err := ifr.SetInet4Addr(mask); err != nil {
			return err
		}
		return unix.IoctlIfreq(sock, unix.SIOCSIFNETMASK, ifr)
	}
}

func up(sock int, ifr *unix.Ifreq) error {
	if err := unix.IoctlIfreq(sock, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, ifr)
}

// addDefaultRoute sends everything through gw.
func addDefaultRoute(gw netip.Addr) error {
	sock, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(sock) }()
	ne := binary.NativeEndian
	msg := make([]byte, 0, 64)
	msg = ne.AppendUint32(msg, 0) // the length, below
	msg = ne.AppendUint16(msg, unix.RTM_NEWROUTE)
	msg = ne.AppendUint16(msg, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	msg = ne.AppendUint32(msg, 1) // sequence
	msg = ne.AppendUint32(msg, 0) // port
	// struct rtmsg, for 0.0.0.0/0
	msg = append(msg, unix.AF_INET, 0, 0, 0, unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, unix.RT_SCOPE_UNIVERSE, unix.RTN_UNICAST)
	msg = ne.AppendUint32(msg, 0)
	msg = ne.AppendUint16(msg, unix.SizeofRtAttr+4)
	msg = ne.AppendUint16(msg, unix.RTA_GATEWAY)
	msg = append(msg, gw.AsSlice()...)
	ne.PutUint32(msg, uint32(len(msg)))
	if err := unix.Sendto(sock, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	reply := make([]byte, 4096)
	n, _, err := unix.Recvfrom(sock, reply, 0)
	if err != nil {
		return err
	}
	if n < unix.SizeofNlMsghdr+4 || ne.Uint16(reply[4:]) != unix.NLMSG_ERROR {
		return errors.New("the kernel's answer is not an acknowledgement")
	}
	if code := int32(ne.Uint32(reply[unix.SizeofNlMsghdr:])); code != 0 {
		return unix.Errno(-code)
	}
	return nil
}
