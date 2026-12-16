//go:build unix

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/htcondor/cedar/client"
	"github.com/htcondor/cedar/security"
)

// The generator gives each simulated host an address of its own in
// 127.0.0.0/8, all of which a Linux host answers on. Each kind of host has
// its own /16s, so a rate-limit class can name one.
var (
	targetNet   = netip.MustParseAddr("127.1.0.1")
	apNet       = netip.MustParseAddr("127.64.0.1")
	attackerNet = netip.MustParseAddr("127.96.0.1")
)

// source returns the nth address counting from base.
func source(base netip.Addr, n int) netip.Addr {
	b := base.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v += uint32(n)
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// ipBindAddressNoPort is Linux's IP_BIND_ADDRESS_NO_PORT: choose the port at
// connect, so two connections from one address to different peers can share it.
const ipBindAddressNoPort = 24

// bindTo returns a dialer control that dials from src, or nil, which leaves
// the choice to the system, if src is the zero Addr.
func bindTo(src netip.Addr) func(network, address string, c syscall.RawConn) error {
	if !src.IsValid() {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			if runtime.GOOS == "linux" {
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBindAddressNoPort, 1)
			}
			err = syscall.Bind(int(fd), &syscall.SockaddrInet4{Addr: src.As4()})
		}); cerr != nil {
			return cerr
		}
		return os.NewSyscallError("bind "+src.String(), err)
	}
}

// dialRaw opens a TCP connection to addr from src.
func dialRaw(ctx context.Context, src netip.Addr, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, Control: bindTo(src)}
	return d.DialContext(ctx, "tcp", addr)
}

// dialCommand opens a command connection to the broker from src.
func dialCommand(ctx context.Context, src netip.Addr, addr string, cmd int, sec *security.SecurityConfig, timeout time.Duration) (*client.HTCondorClient, error) {
	cfg := *sec
	cfg.Command = cmd
	return client.ConnectAndAuthenticateWithConfig(ctx, &client.ClientConfig{
		Address: addr, Timeout: timeout, Security: &cfg, DialControl: bindTo(src),
	})
}

// classify names the kind of a connection error, for counting.
func classify(err error) string {
	var ne net.Error
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET),
		errors.Is(err, syscall.EPIPE), strings.Contains(err.Error(), "EOF"),
		strings.Contains(err.Error(), "connection reset"):
		return "closed by broker"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "no local port (generator limit)"
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENFILE):
		return "no descriptor (generator limit)"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && len(s)-i > 12 {
		s = s[i+2:]
	}
	if len(s) > 90 {
		s = s[:90]
	}
	return s
}

// counter is an atomic count.
type counter = atomic.Int64
