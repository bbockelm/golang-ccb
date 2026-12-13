package main

import (
	"strings"

	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// spliceDescriptorShare is the fraction of the descriptor limit the default
// broker-wide relay cap allows. A relay holds two descriptors; a quarter of
// the limit in relays leaves the other half for registrations (one each) and
// connections mid-handshake, so a relay flood cannot take the descriptors the
// broker needs to accept anything at all.
const spliceDescriptorShare = 4

// brokerLimits reads the rate-limit policy from configuration. When
// CCB_LIMIT_MAX_SPLICES_TOTAL is unset it is derived from the process's
// descriptor limit.
//
// An inside broker does not download the ASN data unless told to: there
// is one on every node a tunneling pool reaches, often started fresh with
// each glidein, and the sources it sees are the daemons beside it.
func brokerLimits(cfg *config.Config, inside bool) (ccbserver.Limits, error) {
	get := cfg.Get
	if inside {
		set := func(name string) (string, bool) {
			v, ok := cfg.Get(name)
			return v, ok && strings.TrimSpace(v) != ""
		}
		get = func(name string) (string, bool) {
			if v, ok := set(name); ok {
				return v, true
			}
			switch {
			case strings.EqualFold(name, ccbserver.ASNDownloadKnob):
				return "false", true
			case strings.EqualFold(name, ccbserver.ASNOrgDownloadKnob):
				// Unset, it follows the prefix-to-AS download.
				if v, ok := set(ccbserver.ASNDownloadKnob); ok {
					return v, true
				}
				return "false", true
			}
			return cfg.Get(name)
		}
	}
	l, err := ccbserver.LimitsFromConfig(get)
	if err != nil {
		return l, err
	}
	if v, ok := cfg.Get(ccbserver.MaxSplicesTotalKnob); (!ok || v == "") && l.Total.MaxSplices == 0 {
		if n := descriptorLimit(); n > 0 {
			l.Total.MaxSplices = int(n / spliceDescriptorShare)
		}
	}
	return l, nil
}

// logLimits records the policy in force, one line per network class.
func logLimits(log *logging.Logger, l ccbserver.Limits) {
	for _, line := range l.Describe() {
		log.Info(logging.DestinationGeneral, "rate limits", "policy", line)
	}
}

// reloadLimits applies a reconfigured policy. A configuration that does not
// parse keeps the policy already in force: a broker that dropped its limits
// because of a typo would be open to exactly the traffic they were set for.
// The server reloads CCB_LIMIT_ASN_FILES if they changed, and keeps the
// table it has if they cannot be loaded.
func reloadLimits(log *logging.Logger, srv *ccbserver.Server, cfg *config.Config) {
	l, err := brokerLimits(cfg, srv.Inside())
	if err == nil {
		err = srv.SetLimits(l)
	}
	if err != nil {
		log.Error(logging.DestinationGeneral, "rate limits not reconfigured; keeping the previous policy", "error", err)
		return
	}
	logLimits(log, srv.Limits())
}
