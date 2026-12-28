package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/htcondor/golang-htcondor/config"
)

// The broker answers `htc-ccb top` on a Unix socket that only its own user
// (and root) can connect to. It is read-only: one JSON topQuery in, one JSON
// topReply out, then it closes.
//
// Other programs on the host may rely on this exchange, not only `htc-ccb
// top`; its field names and the upstream states below are kept stable, and a
// field is only ever added. Unknown fields in a query are ignored. A program
// that wants only whether this inside CCB is registered with its upstreams
// sends
//
//	{"upstreams_only": true}
//
// and gets, without the broker building an activity report,
//
//	{"upstreams": [{"next_hop": "ccb.example.org:9618", "state": "Connected",
//	  "contact": "ccb.example.org:9618#17", "connected_since": "2026-12-27T15:04:05Z",
//	  "reconnects": 2}]}
//
// Any other query gets {"report": {...}, "upstreams": [...]}, the report being
// a ccbserver.ActivityReport, or {"error": "..."}. See topUpstream for the
// upstream fields. "upstreams" is absent for a broker with no upstream (and
// from a broker too old to know the field).

const (
	// topSocketName is the socket's name in $(LOG).
	topSocketName = "htc-ccb.top"
	// topTimeout bounds one query, at either end.
	topTimeout = 10 * time.Second
	// maxTopQuery bounds a query's size, and maxTopClients how many are
	// answered at once.
	maxTopQuery   = 64 << 10
	maxTopClients = 4
)

// topQuery is a query: an ActivityQuery, or with UpstreamsOnly the upstream
// registrations alone.
type topQuery struct {
	ccbserver.ActivityQuery
	// UpstreamsOnly asks for the upstreams and no report, which is cheap
	// enough to ask every few seconds.
	UpstreamsOnly bool `json:"upstreams_only,omitempty"`
}

// topReply is the answer to a query: a report and the upstreams, or why there
// is none.
type topReply struct {
	Report    *ccbserver.ActivityReport `json:"report,omitempty"`
	Upstreams []topUpstream             `json:"upstreams,omitempty"`
	Error     string                    `json:"error,omitempty"`
}

// topUpstream is one upstream registration of an inside CCB, as
// ccbserver.UpstreamStatus has it.
type topUpstream struct {
	// NextHop is the upstream's address as the collector ad publishes it
	// (ccbserver.PublishableAddress).
	NextHop string `json:"next_hop"`
	// State is "Connecting" (never registered yet), "Connected" or
	// "Disconnected" (registered before, not now), as CCBUpstreams in the
	// collector ad.
	State string `json:"state"`
	// Contact is the tunnel contact the upstream last assigned; it is kept
	// while the registration is down, so it says nothing of the state.
	Contact string `json:"contact,omitempty"`
	// ConnectedSince is when the current registration came up, RFC 3339 in
	// UTC; absent unless State is "Connected".
	ConnectedSince time.Time `json:"connected_since,omitzero"`
	// Reconnects counts registrations after the first.
	Reconnects int `json:"reconnects"`
}

func topUpstreams(ups []ccbserver.UpstreamStatus) []topUpstream {
	if len(ups) == 0 {
		return nil
	}
	out := make([]topUpstream, len(ups))
	for i, u := range ups {
		out[i] = topUpstream{
			NextHop: ccbserver.PublishableAddress(u.NextHop), State: u.State, Contact: u.Contact,
			Reconnects: u.Reconnects,
		}
		if !u.ConnectedSince.IsZero() {
			out[i].ConnectedSince = u.ConnectedSince.UTC()
		}
	}
	return out
}

// topSource is what the socket asks the broker.
type topSource struct {
	report    func(ccbserver.ActivityQuery) (ccbserver.ActivityReport, error)
	upstreams func() []ccbserver.UpstreamStatus
}

// topSocketPath is where the socket is: CCB_TOP_SOCKET, else in $(LOG). It is
// "" when CCB_TOP_SOCKET is "none" or there is no LOG directory.
func topSocketPath(cfg interface{ Get(string) (string, bool) }) string {
	if v, ok := cfg.Get("CCB_TOP_SOCKET"); ok && strings.TrimSpace(v) != "" {
		if v = strings.TrimSpace(v); strings.EqualFold(v, "none") {
			return ""
		}
		return v
	}
	dir, ok := cfg.Get("LOG")
	if !ok || strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(strings.TrimSpace(dir), topSocketName)
}

func listenTop(path string) (net.Listener, error) {
	l, err := listenSocket(path, 0o600)
	if err != nil {
		return nil, err
	}
	return l, nil
}

// listenSocket creates a socket at path, replacing one a broker that is gone
// left behind but not one that still answers. It is bound in a directory only
// this user can enter and moved into place once its mode is set, so it is
// never open to anyone the mode keeps out.
func listenSocket(path string, mode os.FileMode) (*net.UnixListener, error) {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("another broker is answering on %s", path)
		}
	}
	dir, err := os.MkdirTemp(filepath.Dir(path), ".ccb") // mode 0700
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	private := filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: private, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false) // it would unlink the private name
	if err := errors.Join(os.Chmod(private, mode), os.Rename(private, path)); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// startTop serves `htc-ccb top` until ctx ends, and returns a function that
// waits for the socket to be gone. Without a socket the broker runs as usual.
func startTop(ctx context.Context, cfg *config.Config, log *slog.Logger, src topSource) (wait func()) {
	path := topSocketPath(cfg)
	if path == "" {
		return func() {}
	}
	l, err := listenTop(path)
	if err != nil {
		log.Warn("`htc-ccb top` will not work: cannot create its socket", "error", err)
		return func() {}
	}
	mine, _ := os.Lstat(path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveTop(ctx, l, src)
		// Unless another broker has put its own there since.
		if st, err := os.Lstat(path); err == nil && os.SameFile(st, mine) {
			_ = os.Remove(path)
		}
	}()
	return func() { <-done }
}

// serveTop answers queries on l until ctx ends, and closes it.
func serveTop(ctx context.Context, l net.Listener, src topSource) {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	defer l.Close()
	slots := make(chan struct{}, maxTopClients)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of file descriptors, say: try again shortly.
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				continue
			}
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			_ = c.Close()
			return
		}
		go func() {
			defer func() { <-slots }()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(topTimeout))
			answerTop(c, src)
		}()
	}
}

func answerTop(c io.ReadWriter, src topSource) {
	var q topQuery
	var reply topReply
	if err := json.NewDecoder(io.LimitReader(c, maxTopQuery)).Decode(&q); err != nil {
		reply.Error = "unreadable query: " + err.Error()
	} else if q.UpstreamsOnly {
		reply.Upstreams = topUpstreams(src.upstreams())
	} else if r, err := src.report(q.ActivityQuery); err != nil {
		reply.Error = err.Error()
	} else {
		reply.Report = &r
		reply.Upstreams = topUpstreams(src.upstreams())
	}
	_ = json.NewEncoder(c).Encode(reply)
}

// askTop asks the broker answering on path. The reply has a report unless q
// asks for the upstreams only.
func askTop(ctx context.Context, path string, q topQuery) (*topReply, error) {
	ctx, cancel := context.WithTimeout(ctx, topTimeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("no broker is running here: %w", err)
		case errors.Is(err, os.ErrPermission):
			return nil, fmt.Errorf("run this as the broker's user, or root: %w", err)
		}
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if err := json.NewEncoder(c).Encode(q); err != nil {
		return nil, fmt.Errorf("asking the broker: %w", err)
	}
	var reply topReply
	if err := json.NewDecoder(c).Decode(&reply); err != nil {
		return nil, fmt.Errorf("reading the broker's answer: %w", err)
	}
	if reply.Error != "" {
		return nil, errors.New(reply.Error)
	}
	if reply.Report == nil && !q.UpstreamsOnly {
		return nil, errors.New("the broker sent no report")
	}
	return &reply, nil
}
