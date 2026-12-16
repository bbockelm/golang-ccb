package ccbserver

import (
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bbockelm/golang-ccb/asn"
)

// The rate-limit configuration knobs. A knob in classKnobs exists once for
// the default class, as CCB_LIMIT_<SUFFIX>, and once per configured class, as
// CCB_LIMIT_<CLASS>_<SUFFIX>; a class knob left unset takes the default
// class's value. The rest are broker-wide.
//
// Every name is spelled out in full here so that the documentation check
// (docs_knobs_test.go) can see each one is read.
const limitPrefix = "CCB_LIMIT_"

// rateKnob is a _RATE/_BURST pair. bytes marks a bandwidth knob, whose values
// take a size suffix.
type rateKnob struct {
	rate, burst string
	bytes       bool
	field       func(*ClassLimits) *Rate
}

var classRateKnobs = []rateKnob{
	{"CCB_LIMIT_CONNECT_RATE", "CCB_LIMIT_CONNECT_BURST", false, func(c *ClassLimits) *Rate { return &c.Connect }},
	{"CCB_LIMIT_CONNECT_CLASS_RATE", "CCB_LIMIT_CONNECT_CLASS_BURST", false, func(c *ClassLimits) *Rate { return &c.ConnectClass }},
	{"CCB_LIMIT_REGISTER_RATE", "CCB_LIMIT_REGISTER_BURST", false, func(c *ClassLimits) *Rate { return &c.Register }},
	{"CCB_LIMIT_REGISTER_CLASS_RATE", "CCB_LIMIT_REGISTER_CLASS_BURST", false, func(c *ClassLimits) *Rate { return &c.RegisterClass }},
	{"CCB_LIMIT_REQUEST_RATE", "CCB_LIMIT_REQUEST_BURST", false, func(c *ClassLimits) *Rate { return &c.Request }},
	{"CCB_LIMIT_REQUEST_CLASS_RATE", "CCB_LIMIT_REQUEST_CLASS_BURST", false, func(c *ClassLimits) *Rate { return &c.RequestClass }},
	{"CCB_LIMIT_PROXY_CONNECT_RATE", "CCB_LIMIT_PROXY_CONNECT_BURST", false, func(c *ClassLimits) *Rate { return &c.ProxyConnect }},
	{"CCB_LIMIT_PROXY_CONNECT_CLASS_RATE", "CCB_LIMIT_PROXY_CONNECT_CLASS_BURST", false, func(c *ClassLimits) *Rate { return &c.ProxyConnectClass }},
	{"CCB_LIMIT_BANDWIDTH_RATE", "CCB_LIMIT_BANDWIDTH_BURST", true, func(c *ClassLimits) *Rate { return &c.Bandwidth }},
	{"CCB_LIMIT_BANDWIDTH_CLASS_RATE", "CCB_LIMIT_BANDWIDTH_CLASS_BURST", true, func(c *ClassLimits) *Rate { return &c.BandwidthClass }},
	{"CCB_LIMIT_BANDWIDTH_SPLICE_RATE", "CCB_LIMIT_BANDWIDTH_SPLICE_BURST", true, func(c *ClassLimits) *Rate { return &c.BandwidthSplice }},
	{"CCB_LIMIT_TARGET_REQUEST_RATE", "CCB_LIMIT_TARGET_REQUEST_BURST", false, func(c *ClassLimits) *Rate { return &c.TargetRequest }},
	{"CCB_LIMIT_TARGET_MESSAGE_RATE", "CCB_LIMIT_TARGET_MESSAGE_BURST", false, func(c *ClassLimits) *Rate { return &c.TargetMessage }},
	{"CCB_LIMIT_PIPE_CHURN_RATE", "CCB_LIMIT_PIPE_CHURN_BURST", false, func(c *ClassLimits) *Rate { return &c.PipeChurn }},
}

type intKnob struct {
	name     string
	min, max int
	field    func(*ClassLimits) *int
}

var classIntKnobs = []intKnob{
	{"CCB_LIMIT_MAX_PENDING", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.MaxPending }},
	{"CCB_LIMIT_MAX_PENDING_CLASS", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.MaxPendingClass }},
	{"CCB_LIMIT_MAX_PENDING_PIPES", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.MaxPendingPipes }},
	{"CCB_LIMIT_MAX_REGISTRATIONS", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.MaxRegistrations }},
	{"CCB_LIMIT_MAX_REGISTRATIONS_CLASS", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.MaxRegistrationsClass }},
	{"CCB_LIMIT_MAX_SPLICES", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.MaxSplices }},
	{"CCB_LIMIT_MAX_SPLICES_CLASS", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.MaxSplicesClass }},
	{"CCB_LIMIT_TARGET_MAX_PENDING_REQUESTS", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.TargetMaxPendingRequests }},
	{"CCB_LIMIT_SOURCE_PREFIX_V4", 0, 32, func(c *ClassLimits) *int { return &c.SourcePrefixV4 }},
	{"CCB_LIMIT_SOURCE_PREFIX_V6", 0, 128, func(c *ClassLimits) *int { return &c.SourcePrefixV6 }},
	{"CCB_LIMIT_PROBE_PENALTY_BURST", 1, math.MaxInt32, func(c *ClassLimits) *int { return &c.ProbeLockout.PenaltyBurst }},
	{"CCB_LIMIT_AUTH_PENALTY_BURST", 1, math.MaxInt32, func(c *ClassLimits) *int { return &c.AuthLockout.PenaltyBurst }},
	{"CCB_LIMIT_PROBE_WEIGHT_EMPTY", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.EmptyConnectionWeight }},
	{"CCB_LIMIT_HTTPS_SESSIONS", 0, math.MaxInt32, func(c *ClassLimits) *int { return &c.HTTPSSessions }},
}

// sizeKnob is a byte count, with an optional K, M or G suffix.
type sizeKnob struct {
	name  string
	field func(*ClassLimits) *int64
}

var classSizeKnobs = []sizeKnob{
	{"CCB_LIMIT_MAX_PENDING_BYTES", func(c *ClassLimits) *int64 { return &c.MaxPendingBytes }},
	{"CCB_LIMIT_MAX_PENDING_BYTES_CLASS", func(c *ClassLimits) *int64 { return &c.MaxPendingBytesClass }},
}

// durationKnob is a number of seconds. positive refuses 0.
type durationKnob struct {
	name     string
	positive bool
	field    func(*ClassLimits) *time.Duration
}

var classDurationKnobs = []durationKnob{
	{"CCB_LIMIT_PROBE_PENALTY_DECAY", true, func(c *ClassLimits) *time.Duration { return &c.ProbeLockout.PenaltyDecay }},
	{"CCB_LIMIT_PROBE_BAN_TIME", true, func(c *ClassLimits) *time.Duration { return &c.ProbeLockout.BanTime }},
	{"CCB_LIMIT_PROBE_MAX_BAN_TIME", true, func(c *ClassLimits) *time.Duration { return &c.ProbeLockout.MaxBanTime }},
	{"CCB_LIMIT_AUTH_PENALTY_DECAY", true, func(c *ClassLimits) *time.Duration { return &c.AuthLockout.PenaltyDecay }},
	{"CCB_LIMIT_AUTH_BAN_TIME", true, func(c *ClassLimits) *time.Duration { return &c.AuthLockout.BanTime }},
	{"CCB_LIMIT_AUTH_MAX_BAN_TIME", true, func(c *ClassLimits) *time.Duration { return &c.AuthLockout.MaxBanTime }},
	{"CCB_LIMIT_VOUCH_TIME", false, func(c *ClassLimits) *time.Duration { return &c.VouchTime }},
}

type boolKnob struct {
	name  string
	field func(*ClassLimits) *bool
}

var classBoolKnobs = []boolKnob{
	{"CCB_LIMIT_PROBE_BAN", func(c *ClassLimits) *bool { return &c.ProbeLockout.Enabled }},
	{"CCB_LIMIT_AUTH_BAN", func(c *ClassLimits) *bool { return &c.AuthLockout.Enabled }},
}

// reservedClassNames would make knob names ambiguous or are taken: DEFAULT
// is the class of every source in no other, and the lockout tracks' names
// begin knobs of their own (a class called PROBE would read
// CCB_LIMIT_PROBE_BAN_TIME as its own BAN_TIME).
var reservedClassNames = map[string]bool{
	defaultClassName: true, "PROBE": true, "AUTH": true, "BAN": true, "VOUCH": true,
}

// knobClassNetworks names the networks a class covers, and knobClassASNs
// the origin AS numbers. They exist only in their per-class spellings,
// CCB_LIMIT_<CLASS>_NETWORKS and CCB_LIMIT_<CLASS>_ASNS.
const (
	knobClassNetworks = "CCB_LIMIT_NETWORKS"
	knobClassASNs     = "CCB_LIMIT_ASNS"
)

// Broker-wide knobs.
const (
	knobEnable            = "CCB_LIMIT_ENABLE"
	knobClasses           = "CCB_LIMIT_CLASSES"
	knobMaxWait           = "CCB_LIMIT_MAX_WAIT"
	knobLoopback          = "CCB_LIMIT_LOOPBACK"
	knobMaxTracked        = "CCB_LIMIT_MAX_TRACKED_SOURCES"
	knobMaxRegistrations  = "CCB_LIMIT_MAX_REGISTRATIONS_TOTAL"
	knobMaxSplicesTotal   = "CCB_LIMIT_MAX_SPLICES_TOTAL"
	knobMaxPendingBytesT  = "CCB_LIMIT_MAX_PENDING_BYTES_TOTAL"
	knobConnectTotal      = "CCB_LIMIT_CONNECT_TOTAL_RATE"
	knobConnectTotalB     = "CCB_LIMIT_CONNECT_TOTAL_BURST"
	knobRegisterTotal     = "CCB_LIMIT_REGISTER_TOTAL_RATE"
	knobRegisterTotalB    = "CCB_LIMIT_REGISTER_TOTAL_BURST"
	knobRequestTotal      = "CCB_LIMIT_REQUEST_TOTAL_RATE"
	knobRequestTotalB     = "CCB_LIMIT_REQUEST_TOTAL_BURST"
	knobProxyConnectTotal = "CCB_LIMIT_PROXY_CONNECT_TOTAL_RATE"
	knobProxyConnTotalB   = "CCB_LIMIT_PROXY_CONNECT_TOTAL_BURST"
	knobBandwidthTotal    = "CCB_LIMIT_BANDWIDTH_TOTAL_RATE"
	knobBandwidthTotalB   = "CCB_LIMIT_BANDWIDTH_TOTAL_BURST"
	knobJobFlow           = "CCB_LIMIT_JOB_FLOW_TOTAL_RATE"
	knobJobFlowB          = "CCB_LIMIT_JOB_FLOW_TOTAL_BURST"
	knobJobBandwidth      = "CCB_LIMIT_JOB_BANDWIDTH_TOTAL_RATE"
	knobJobBandwidthB     = "CCB_LIMIT_JOB_BANDWIDTH_TOTAL_BURST"
	knobMaxJobFlows       = "CCB_LIMIT_MAX_JOB_FLOWS_TOTAL"
	knobBanMode           = "CCB_LIMIT_BAN_MODE"
	knobBanMemory         = "CCB_LIMIT_BAN_MEMORY"
	knobMaxBanned         = "CCB_LIMIT_MAX_BANNED_SOURCES"
	knobASNFiles          = "CCB_LIMIT_ASN_FILES"
	knobUnknownShare      = "CCB_LIMIT_UNKNOWN_SHARE"
	knobJobIdentityShare  = "CCB_LIMIT_JOB_IDENTITY_SHARE"
	knobASNShare          = "CCB_LIMIT_ASN_SHARE"

	knobASNDownload            = "CCB_LIMIT_ASN_DOWNLOAD"
	knobASNDownloadDir         = "CCB_LIMIT_ASN_DOWNLOAD_DIR"
	knobASNDownloadURLV4       = "CCB_LIMIT_ASN_DOWNLOAD_URL_V4"
	knobASNDownloadURLV6       = "CCB_LIMIT_ASN_DOWNLOAD_URL_V6"
	knobASNDownloadInterval    = "CCB_LIMIT_ASN_DOWNLOAD_INTERVAL"
	knobASNOrgDownload         = "CCB_LIMIT_ASN_ORG_DOWNLOAD"
	knobASNOrgDownloadURL      = "CCB_LIMIT_ASN_ORG_DOWNLOAD_URL"
	knobASNOrgDownloadInterval = "CCB_LIMIT_ASN_ORG_DOWNLOAD_INTERVAL"
)

// ASNDownloadKnob and ASNOrgDownloadKnob name the knobs that turn the ASN
// downloads on and off, for a daemon that changes their defaults.
const (
	ASNDownloadKnob    = knobASNDownload
	ASNOrgDownloadKnob = knobASNOrgDownload
)

// MaxSplicesTotalKnob names the knob for Total.MaxSplices, for a daemon that
// derives its own default when it is unset.
const MaxSplicesTotalKnob = knobMaxSplicesTotal

// classKnob renames a default-class knob for class.
func classKnob(name, class string) string {
	return limitPrefix + class + "_" + strings.TrimPrefix(name, limitPrefix)
}

// LimitsFromConfig builds the rate-limit policy from HTCondor configuration,
// starting from DefaultLimits. get looks a knob up. With CCB_LIMIT_ENABLE
// false it returns the zero Limits, which limits nothing.
func LimitsFromConfig(get func(string) (string, bool)) (Limits, error) {
	lookup := func(name string) (string, bool) {
		v, ok := get(name)
		v = strings.TrimSpace(v)
		return v, ok && v != ""
	}
	if v, ok := lookup(knobEnable); ok {
		on, err := parseBool(v)
		if err != nil {
			return Limits{}, fmt.Errorf("%s: %w", knobEnable, err)
		}
		if !on {
			return Limits{}, nil
		}
	}

	l := DefaultLimits()
	if err := applyClassKnobs(lookup, &l.Default, ""); err != nil {
		return Limits{}, err
	}

	if v, ok := lookup(knobMaxWait); ok {
		d, err := parseSeconds(v, false)
		if err != nil {
			return Limits{}, fmt.Errorf("%s: %w", knobMaxWait, err)
		}
		l.MaxWait = d
	}
	if v, ok := lookup(knobBanMode); ok {
		switch m := BanMode(strings.ToLower(v)); m {
		case BanOff, BanObserve, BanEnforce:
			l.BanMode = m
		default:
			return Limits{}, fmt.Errorf("%s: want enforce, observe or off, not %q", knobBanMode, v)
		}
	}
	if v, ok := lookup(knobBanMemory); ok {
		d, err := parseSeconds(v, true)
		if err != nil {
			return Limits{}, fmt.Errorf("%s: %w", knobBanMemory, err)
		}
		l.BanMemory = d
	}
	if v, ok := lookup(knobLoopback); ok {
		on, err := parseBool(v)
		if err != nil {
			return Limits{}, fmt.Errorf("%s: %w", knobLoopback, err)
		}
		l.LimitLoopback = on
	}
	if err := applyBrokerKnobs(lookup, &l); err != nil {
		return Limits{}, err
	}

	if v, ok := lookup(knobASNFiles); ok {
		l.ASNFiles = splitList(v)
	}
	dl, err := asnDownloadFromConfig(lookup, len(l.ASNFiles) > 0)
	if err != nil {
		return Limits{}, err
	}
	l.ASNDownload = dl
	if v, ok := lookup(knobClasses); ok {
		names := splitList(v)
		if err := checkClassNames(names); err != nil {
			return Limits{}, err
		}
		for _, name := range names {
			c, err := classFromConfig(lookup, name, l.Default)
			if err != nil {
				return Limits{}, err
			}
			if len(c.ASNs) > 0 && len(l.ASNFiles) == 0 && !l.ASNDownload.Prefixes {
				return Limits{}, fmt.Errorf("%s is set, but %s is not and %s is off: there is nothing to match the ASNs against",
					classKnob(knobClassASNs, name), knobASNFiles, knobASNDownload)
			}
			l.Classes = append(l.Classes, c)
		}
	}
	if err := l.validate(); err != nil {
		return Limits{}, err
	}
	return l, nil
}

// applyShareKnobs reads the per-cent knobs.
func applyShareKnobs(lookup func(string) (string, bool), l *Limits) error {
	for _, k := range []struct {
		name string
		dst  *int
	}{
		{knobUnknownShare, &l.UnknownShare},
		{knobASNShare, &l.ASNShare},
		{knobJobIdentityShare, &l.Total.JobIdentityShare},
	} {
		if v, ok := lookup(k.name); ok {
			n, err := parseCount(v, 0, 100)
			if err != nil {
				return fmt.Errorf("%s: %w", k.name, err)
			}
			*k.dst = n
		}
	}
	return nil
}

// asnDownloadFromConfig reads the ASN download knobs. The prefix-to-AS
// files are downloaded unless CCB_LIMIT_ASN_FILES names files of the
// administrator's own (then only if CCB_LIMIT_ASN_DOWNLOAD says so); the
// organizations file follows that choice unless CCB_LIMIT_ASN_ORG_DOWNLOAD
// says otherwise. The files go in CCB_LIMIT_ASN_DOWNLOAD_DIR, by default
// $(SPOOL)/htc-ccb-asn; with neither set, nothing is downloaded unless a
// knob asks for it, which is then an error.
func asnDownloadFromConfig(lookup func(string) (string, bool), haveFiles bool) (ASNDownload, error) {
	var d ASNDownload
	boolKnob := func(name string, def bool) (bool, bool, error) {
		v, ok := lookup(name)
		if !ok {
			return def, false, nil
		}
		on, err := parseBool(v)
		if err != nil {
			return false, true, fmt.Errorf("%s: %w", name, err)
		}
		return on, true, nil
	}
	prefixes, setP, err := boolKnob(knobASNDownload, !haveFiles)
	if err != nil {
		return d, err
	}
	orgs, setO, err := boolKnob(knobASNOrgDownload, prefixes)
	if err != nil {
		return d, err
	}
	if !prefixes && !orgs {
		return d, nil
	}
	dir, ok := lookup(knobASNDownloadDir)
	if ok && !filepath.IsAbs(dir) {
		return d, fmt.Errorf("%s: want an absolute path, not %q", knobASNDownloadDir, dir)
	}
	if !ok {
		if spool, ok := lookup("SPOOL"); ok && filepath.IsAbs(spool) {
			dir = filepath.Join(spool, ASNDownloadDirName)
		}
	}
	if dir == "" {
		if (prefixes && setP) || (orgs && setO) {
			return d, fmt.Errorf("%s: downloading needs a directory: set %s, or SPOOL to an absolute path",
				knobASNDownload, knobASNDownloadDir)
		}
		return d, nil
	}
	d = ASNDownload{Prefixes: prefixes, Orgs: orgs, Dir: dir}
	d.URLV4, _ = lookup(knobASNDownloadURLV4)
	d.URLV6, _ = lookup(knobASNDownloadURLV6)
	d.OrgURL, _ = lookup(knobASNOrgDownloadURL)
	for _, k := range []struct {
		name string
		dst  *time.Duration
	}{{knobASNDownloadInterval, &d.Interval}, {knobASNOrgDownloadInterval, &d.OrgInterval}} {
		if v, ok := lookup(k.name); ok {
			iv, err := parseSeconds(v, true)
			if err != nil {
				return ASNDownload{}, fmt.Errorf("%s: %w", k.name, err)
			}
			if iv < MinASNDownloadInterval {
				return ASNDownload{}, fmt.Errorf("%s: at least %d seconds, not %s", k.name,
					int(MinASNDownloadInterval/time.Second), v)
			}
			*k.dst = iv
		}
	}
	for _, k := range []struct{ name, v string }{
		{knobASNDownloadURLV4, d.URLV4}, {knobASNDownloadURLV6, d.URLV6}, {knobASNOrgDownloadURL, d.OrgURL}} {
		if k.v != "" {
			if err := asn.CheckURL(k.v); err != nil {
				return ASNDownload{}, fmt.Errorf("%s: %w", k.name, err)
			}
		}
	}
	return d, nil
}

// classFromConfig reads one network class: its networks, its ASNs, and the
// knobs it sets over def.
func classFromConfig(lookup func(string) (string, bool), name string, def ClassLimits) (NetworkClass, error) {
	c := NetworkClass{Name: name, Limits: def}
	netKnob, asnKnob := classKnob(knobClassNetworks, name), classKnob(knobClassASNs, name)
	nv, netSet := lookup(netKnob)
	av, asnSet := lookup(asnKnob)
	if !netSet && !asnSet {
		return c, fmt.Errorf("%s lists class %s, but neither %s nor %s is set", knobClasses, name, netKnob, asnKnob)
	}
	if netSet {
		nets, err := parseNetworks(nv)
		if err != nil {
			return c, fmt.Errorf("%s: %w", netKnob, err)
		}
		c.Networks = nets
	}
	if asnSet {
		asns, err := parseASNs(av)
		if err != nil {
			return c, fmt.Errorf("%s: %w", asnKnob, err)
		}
		c.ASNs = asns
	}
	if err := applyClassKnobs(lookup, &c.Limits, name); err != nil {
		return c, err
	}
	return c, nil
}

// parseASNs reads a list of AS numbers, each "AS64500" or "64500".
func parseASNs(v string) ([]uint32, error) {
	var out []uint32
	for _, f := range splitList(v) {
		n, err := asn.ParseASN(f)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no AS numbers listed")
	}
	return out, nil
}

// applyBrokerKnobs overrides l with the broker-wide counts, caps and rates
// that are set.
func applyBrokerKnobs(lookup func(string) (string, bool), l *Limits) error {
	if err := applyShareKnobs(lookup, l); err != nil {
		return err
	}
	for _, k := range []struct {
		name string
		dst  *int
	}{
		{knobMaxTracked, &l.MaxTrackedSources},
		{knobMaxBanned, &l.MaxBannedSources},
		{knobMaxRegistrations, &l.Total.MaxRegistrations},
		{knobMaxSplicesTotal, &l.Total.MaxSplices},
		{knobMaxJobFlows, &l.Total.MaxJobFlows},
	} {
		if v, ok := lookup(k.name); ok {
			n, err := parseCount(v, 0, math.MaxInt32)
			if err != nil {
				return fmt.Errorf("%s: %w", k.name, err)
			}
			*k.dst = n
		}
	}
	if v, ok := lookup(knobMaxPendingBytesT); ok {
		n, err := parseByteCount(v)
		if err != nil {
			return fmt.Errorf("%s: %w", knobMaxPendingBytesT, err)
		}
		l.Total.MaxPendingBytes = n
	}
	for _, k := range []struct {
		rate, burst string
		bytes       bool
		dst         *Rate
	}{
		{knobConnectTotal, knobConnectTotalB, false, &l.Total.Connect},
		{knobRegisterTotal, knobRegisterTotalB, false, &l.Total.Register},
		{knobRequestTotal, knobRequestTotalB, false, &l.Total.Request},
		{knobProxyConnectTotal, knobProxyConnTotalB, false, &l.Total.ProxyConnect},
		{knobBandwidthTotal, knobBandwidthTotalB, true, &l.Total.Bandwidth},
		{knobJobFlow, knobJobFlowB, false, &l.Total.JobFlow},
		{knobJobBandwidth, knobJobBandwidthB, true, &l.Total.JobBandwidth},
	} {
		if err := applyRate(lookup, k.rate, k.burst, k.bytes, k.dst); err != nil {
			return err
		}
	}
	return nil
}

// applyClassKnobs overrides dst with the knobs set for class ("" for the
// default class).
func applyClassKnobs(lookup func(string) (string, bool), dst *ClassLimits, class string) error {
	name := func(n string) string {
		if class == "" {
			return n
		}
		return classKnob(n, class)
	}
	for _, k := range classRateKnobs {
		if err := applyRate(lookup, name(k.rate), name(k.burst), k.bytes, k.field(dst)); err != nil {
			return err
		}
	}
	for _, k := range classIntKnobs {
		if v, ok := lookup(name(k.name)); ok {
			n, err := parseCount(v, k.min, k.max)
			if err != nil {
				return fmt.Errorf("%s: %w", name(k.name), err)
			}
			*k.field(dst) = n
		}
	}
	for _, k := range classSizeKnobs {
		if v, ok := lookup(name(k.name)); ok {
			n, err := parseByteCount(v)
			if err != nil {
				return fmt.Errorf("%s: %w", name(k.name), err)
			}
			*k.field(dst) = n
		}
	}
	for _, k := range classDurationKnobs {
		if v, ok := lookup(name(k.name)); ok {
			d, err := parseSeconds(v, k.positive)
			if err != nil {
				return fmt.Errorf("%s: %w", name(k.name), err)
			}
			*k.field(dst) = d
		}
	}
	for _, k := range classBoolKnobs {
		if v, ok := lookup(name(k.name)); ok {
			b, err := parseBool(v)
			if err != nil {
				return fmt.Errorf("%s: %w", name(k.name), err)
			}
			*k.field(dst) = b
		}
	}
	return nil
}

// applyRate reads a _RATE/_BURST pair into dst. A _RATE set without its
// _BURST gets one second's worth of burst, not the burst it replaced: a burst
// sized for one rate is rarely right for another.
func applyRate(lookup func(string) (string, bool), rateName, burstName string, bytes bool, dst *Rate) error {
	rv, rateSet := lookup(rateName)
	bv, burstSet := lookup(burstName)
	if rateSet {
		r, err := parseRate(rv, bytes)
		if err != nil {
			return fmt.Errorf("%s: %w", rateName, err)
		}
		dst.PerSecond = r
		dst.Burst = 0
	}
	if burstSet {
		b, err := parseBurst(bv, bytes)
		if err != nil {
			return fmt.Errorf("%s: %w", burstName, err)
		}
		dst.Burst = b
	}
	return nil
}

// checkClassNames refuses class names that are empty, repeated, or that
// would make some knob name mean two things -- a class called TARGET would
// read CCB_LIMIT_TARGET_REQUEST_RATE as its own REQUEST_RATE.
func checkClassNames(names []string) error {
	owner := map[string]string{}
	claim := func(knob, who string) error {
		if prev, ok := owner[knob]; ok && prev != who {
			return fmt.Errorf("%s: knob %s would belong to both %s and %s; rename the class", knobClasses, knob, prev, who)
		}
		owner[knob] = who
		return nil
	}
	global := []string{knobEnable, knobClasses, knobMaxWait, knobLoopback, knobMaxTracked, knobMaxRegistrations,
		knobMaxSplicesTotal, knobMaxPendingBytesT, knobConnectTotal, knobConnectTotalB, knobRegisterTotal, knobRegisterTotalB,
		knobRequestTotal, knobRequestTotalB, knobProxyConnectTotal, knobProxyConnTotalB,
		knobBandwidthTotal, knobBandwidthTotalB,
		knobJobFlow, knobJobFlowB, knobJobBandwidth, knobJobBandwidthB, knobMaxJobFlows, knobBanMode, knobBanMemory, knobMaxBanned, knobASNFiles,
		knobASNDownload, knobASNDownloadDir, knobASNDownloadURLV4, knobASNDownloadURLV6, knobASNDownloadInterval,
		knobASNOrgDownload, knobASNOrgDownloadURL, knobASNOrgDownloadInterval,
		knobUnknownShare, knobASNShare, knobJobIdentityShare}
	classable := classKnobNames()
	for _, k := range append(global, classable...) {
		_ = claim(k, "the default settings")
	}
	seen := map[string]bool{}
	for _, n := range names {
		if !validClassName(n) {
			return fmt.Errorf("%s: class name %q must be letters, digits and underscores", knobClasses, n)
		}
		up := strings.ToUpper(n)
		if seen[up] {
			return fmt.Errorf("%s: class %s is listed twice", knobClasses, n)
		}
		seen[up] = true
		if reservedClassNames[up] {
			return fmt.Errorf("%s: class name %s is reserved", knobClasses, n)
		}
		who := "class " + n
		for _, k := range append(classable, knobClassNetworks, knobClassASNs) {
			if err := claim(strings.ToUpper(classKnob(k, n)), who); err != nil {
				return err
			}
		}
	}
	return nil
}

// classKnobNames lists every per-class knob, in its default-class spelling.
func classKnobNames() []string {
	var out []string
	for _, k := range classRateKnobs {
		out = append(out, k.rate, k.burst)
	}
	for _, k := range classIntKnobs {
		out = append(out, k.name)
	}
	for _, k := range classSizeKnobs {
		out = append(out, k.name)
	}
	for _, k := range classDurationKnobs {
		out = append(out, k.name)
	}
	for _, k := range classBoolKnobs {
		out = append(out, k.name)
	}
	return out
}

func validClassName(n string) bool {
	if n == "" {
		return false
	}
	for _, r := range n {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

// parseNetworks reads a list of CIDR networks or single addresses. IPv4
// written as IPv6 (::ffff:192.0.2.0/120) is IPv4.
func parseNetworks(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range splitList(v) {
		if p, err := netip.ParsePrefix(f); err == nil {
			if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
			continue
		}
		if a, err := netip.ParseAddr(f); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			continue
		}
		return nil, fmt.Errorf("%q is not a network (want e.g. 192.0.2.0/24 or 2001:db8::/32)", f)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no networks listed")
	}
	return out, nil
}

// parseRate reads operations per second, or for a bandwidth knob bytes per
// second with an optional K, M or G suffix (powers of 1024) and optional
// trailing "B" or "/s".
func parseRate(v string, bytes bool) (float64, error) {
	if bytes {
		n, err := parseSize(v)
		if err != nil {
			return 0, err
		}
		return n, nil
	}
	r, err := strconv.ParseFloat(v, 64)
	if err != nil || r < 0 || math.IsInf(r, 0) || math.IsNaN(r) {
		return 0, fmt.Errorf("want a non-negative number per second, not %q", v)
	}
	return r, nil
}

func parseBurst(v string, bytes bool) (int, error) {
	if bytes {
		n, err := parseSize(v)
		if err != nil {
			return 0, err
		}
		if n > math.MaxInt32 {
			return 0, fmt.Errorf("%q is too large", v)
		}
		return int(n), nil
	}
	return parseCount(v, 0, math.MaxInt32)
}

func parseSize(v string) (float64, error) {
	s := strings.ToUpper(strings.TrimSpace(v))
	s = strings.TrimSuffix(s, "/S")
	s = strings.TrimSuffix(s, "B")
	s = strings.TrimSuffix(s, "I") // KiB, MiB
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "K"):
		mult, s = 1<<10, strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "M"):
		mult, s = 1<<20, strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "G"):
		mult, s = 1<<30, strings.TrimSuffix(s, "G")
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || n < 0 || math.IsInf(n, 0) || math.IsNaN(n) {
		return 0, fmt.Errorf("want a byte count such as 500K or 10M, not %q", v)
	}
	return n * mult, nil
}

// ParseByteCount reads a whole number of bytes, with an optional K, M or G
// suffix (powers of 1024), as the CCB_LIMIT_*_BYTES knobs take.
func ParseByteCount(v string) (int64, error) { return parseByteCount(v) }

// parseByteCount reads a whole number of bytes, with an optional K, M or G
// suffix as parseSize takes.
func parseByteCount(v string) (int64, error) {
	n, err := parseSize(v)
	if err != nil {
		return 0, err
	}
	if n > math.MaxInt64/2 {
		return 0, fmt.Errorf("%q is too large", v)
	}
	return int64(n), nil
}

// parseSeconds reads a non-negative number of seconds; positive also refuses 0.
func parseSeconds(v string, positive bool) (time.Duration, error) {
	secs, err := strconv.ParseFloat(v, 64)
	if err != nil || secs < 0 || (positive && secs == 0) || math.IsInf(secs, 0) || math.IsNaN(secs) ||
		secs > float64(math.MaxInt64/int64(time.Second)) {
		if positive {
			return 0, fmt.Errorf("want a positive number of seconds, not %q", v)
		}
		return 0, fmt.Errorf("want a number of seconds, not %q", v)
	}
	return time.Duration(secs * float64(time.Second)), nil
}

func parseCount(v string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("want a whole number from %d to %d, not %q", lo, hi, v)
	}
	return n, nil
}

func parseBool(v string) (bool, error) {
	switch strings.ToLower(v) {
	case "true", "yes", "1", "on", "t", "y":
		return true, nil
	case "false", "no", "0", "off", "f", "n":
		return false, nil
	}
	return false, fmt.Errorf("want true or false, not %q", v)
}

// splitList splits an HTCondor list on commas and whitespace.
func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
}
