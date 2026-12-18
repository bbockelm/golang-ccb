package main

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/commands"
	htcondor "github.com/htcondor/golang-htcondor"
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

// adKey is what an advertising loop reads once, when it starts: where it
// sends the ad, how often, and the name the ad has. A reconfig that changes
// any of them restarts the loop.
type adKey struct {
	collectors string // COLLECTOR_HOST
	interval   string // CCB_UPDATE_INTERVAL, UPDATE_INTERVAL
	name       string // the ad's Name
}

// advertiser runs the daemon's collector advertisement while CCB_ADVERTISE
// is on, and follows it on reconfig: turned off, the loop stops and
// invalidates the ad; turned on, it starts again; a new collector, update
// interval or name restarts it, invalidating the ad under its old name.
type advertiser struct {
	d      *daemon.Daemon
	srv    *ccbserver.Server
	parent context.Context
	// myAddress replaces the MyAddress d publishes, which names the
	// shared-port endpoint d registered, when the broker serves on another
	// one; "" otherwise.
	myAddress string

	mu      sync.Mutex
	stopped bool               // stop was called: nothing starts again
	running *adKey             // the running loop's key; nil when off
	cancel  context.CancelFunc // ends the running loop
	last    chan struct{}      // closed when the latest loop and its invalidation have finished
}

func newAdvertiser(ctx context.Context, d *daemon.Daemon, srv *ccbserver.Server, myAddress string) *advertiser {
	a := &advertiser{d: d, srv: srv, parent: ctx, myAddress: myAddress}
	a.apply(d.Config())
	d.OnReconfig(a.apply)
	return a
}

func (a *advertiser) apply(cfg *config.Config) {
	get := func(k string) string { v, _ := cfg.Get(k); return strings.TrimSpace(v) }
	key := adKey{
		collectors: get("COLLECTOR_HOST"),
		interval:   get("CCB_UPDATE_INTERVAL") + "," + get("UPDATE_INTERVAL"),
		name:       a.adName(),
	}
	a.set(advertiseEnabled(cfg, a.srv.Inside()), key)
}

// adName is the Name the daemon gives its ad under the current
// configuration.
func (a *advertiser) adName() string {
	ad := classad.New()
	a.d.PublishAd(ad)
	name, _ := ad.EvaluateAttrString("Name")
	return name
}

func (a *advertiser) set(on bool, key adKey) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped || a.parent.Err() != nil {
		return
	}
	old := a.running
	if (old == nil && !on) || (old != nil && on && *old == key) {
		return
	}
	if old != nil {
		a.cancel()
		a.running, a.cancel = nil, nil
	}
	var ctx context.Context
	if on {
		ctx, a.cancel = context.WithCancel(a.parent)
		a.running = &key
	}
	prev, done := a.last, make(chan struct{})
	a.last = done
	go func() {
		defer close(done)
		// A loop just stopped may still be invalidating the ad; let it
		// finish, so the invalidation cannot land after the new update.
		if prev != nil {
			<-prev
		}
		// The stopped loop invalidated the ad under the name the
		// configuration gives now; under a new name, the ad it sent is
		// still there.
		if old != nil && old.name != key.name {
			a.invalidate(*old)
		}
		if on {
			a.d.Advertise(ctx, daemon.AdvertiseConfig{MyType: adType, Augment: a.augment})
		}
	}()
}

// stop ends the advertisement and waits for the ad's invalidation. Nothing
// starts it again.
func (a *advertiser) stop() {
	a.mu.Lock()
	a.stopped = true
	if a.cancel != nil {
		a.cancel()
		a.running, a.cancel = nil, nil
	}
	done := a.last
	a.mu.Unlock()
	if done != nil {
		<-done
	}
}

// invalidate withdraws the ad named key.name from key's collectors.
func (a *advertiser) invalidate(key adKey) {
	q := classad.New()
	q.InsertAttrString("MyType", "Query")
	q.InsertAttrString("TargetType", adType)
	q.InsertAttrString("Name", key.name)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ctx = htcondor.WithDaemonCredential(ctx, "withdrawing this daemon's ad from the collector")
	hosts := strings.FieldsFunc(key.collectors, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n'
	})
	for _, h := range hosts {
		_ = htcondor.NewCollector(h).Advertise(ctx, q, &htcondor.AdvertiseOptions{Command: commands.INVALIDATE_ADS_GENERIC})
	}
}

// augment adds the broker's statistics to the daemon's base ad. MyAddress is
// the broker's public address, the one in its contacts, unless that is a
// wildcard bind; then it is the command socket's address.
func (a *advertiser) augment(ad *classad.ClassAd) {
	a.srv.PublishStats(ad)
	if a.myAddress != "" {
		ad.InsertAttrString("MyAddress", "<"+strings.Trim(a.myAddress, "<>")+">")
	}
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
