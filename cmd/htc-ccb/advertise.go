package main

import (
	"context"
	"net"
	"strings"
	"sync"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/daemon"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// adType is the MyType of the broker's collector ad. `condor_status
// -subsystem CCB` lists these ads.
const adType = "CCB"

// advertiseEnabled reads CCB_ADVERTISE: whether the broker sends its ad to
// the collector. An outside broker does by default; an inside broker, one
// per glidein or worker node, does not.
func advertiseEnabled(cfg interface{ Get(string) (string, bool) }, inside bool) bool {
	return configBool(cfg, "CCB_ADVERTISE", !inside)
}

// advertiser runs the daemon's collector advertisement while CCB_ADVERTISE
// is on, and follows it on reconfig: turned off, the loop stops and
// invalidates the ad; turned on, it starts again.
type advertiser struct {
	d      *daemon.Daemon
	srv    *ccbserver.Server
	parent context.Context

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{} // closed when the running loop has finished
}

func newAdvertiser(ctx context.Context, d *daemon.Daemon, srv *ccbserver.Server) *advertiser {
	a := &advertiser{d: d, srv: srv, parent: ctx}
	a.apply(d.Config())
	d.OnReconfig(a.apply)
	return a
}

func (a *advertiser) apply(cfg *config.Config) {
	a.set(advertiseEnabled(cfg, a.srv.Inside()))
}

func (a *advertiser) set(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if on == (a.cancel != nil) {
		return
	}
	if !on {
		a.cancel()
		a.cancel = nil
		return
	}
	ctx, cancel := context.WithCancel(a.parent)
	prev, done := a.done, make(chan struct{})
	a.cancel, a.done = cancel, done
	go func() {
		defer close(done)
		// A loop just stopped may still be invalidating the ad; let it
		// finish, so the invalidation cannot land after the new update.
		if prev != nil {
			<-prev
		}
		a.d.Advertise(ctx, daemon.AdvertiseConfig{MyType: adType, Augment: a.augment})
	}()
}

// stop ends the advertisement and waits for the ad's invalidation.
func (a *advertiser) stop() {
	a.mu.Lock()
	if a.cancel != nil {
		a.cancel()
		a.cancel = nil
	}
	done := a.done
	a.mu.Unlock()
	if done != nil {
		<-done
	}
}

// augment adds the broker's statistics to the daemon's base ad. MyAddress is
// the broker's public address, the one in its contacts, unless that is a
// wildcard bind.
func (a *advertiser) augment(ad *classad.ClassAd) {
	a.srv.PublishStats(ad)
	if pub := strings.Trim(a.srv.PublicAddress(), "<>"); routable(pub) {
		ad.InsertAttrString("MyAddress", "<"+pub+">")
	}
}

// routable reports whether a "host:port" (or Sinful body) names a host a
// peer can dial: not empty and not a wildcard.
func routable(addr string) bool {
	if addr == "" {
		return false
	}
	host := addr
	if h, _, err := net.SplitHostPort(strings.SplitN(addr, "?", 2)[0]); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		return false
	}
	return host != ""
}
