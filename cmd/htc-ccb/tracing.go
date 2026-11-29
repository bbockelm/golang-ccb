//go:build !notracing

package main

import (
	"context"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
	"github.com/bbockelm/golang-ccb/tracing"
)

// tracingShutdownTimeout bounds the flush of batched spans on exit, so an
// unreachable collector cannot hold up a shutdown.
const tracingShutdownTimeout = 5 * time.Second

// startTracing reads CCB_OTEL_ENDPOINT and, when it is set, starts an OTLP/HTTP
// exporter and returns the broker's tracing hooks and a function that flushes
// and stops the exporter. Unset, or a value it cannot use, returns nil hooks
// and a no-op stop: no TracerProvider is installed and the broker runs exactly
// as without tracing.
//
// CCB_OTEL_SAMPLE_RATIO is the fraction of operations that start a trace of
// their own, default 0: the broker then records only work inside a trace a
// caller sampled, which needs a caller that can send one (see
// docs/design/TRACING.md).
//
// CCB_OTEL_TRUSTED_PEERS lists the identities (user@domain, *@domain, or *)
// whose CEDAR trace context the broker takes as the parent of its span for a
// command, when the peer also authenticated over an encrypted session. Empty,
// the default, honours no caller's context as a parent: each becomes a link
// on a trace the broker roots at its own ratio.
//
// CCB_OTEL_TOKEN_FILE names a file holding the collector's bearer token, read
// once here, as root (tracing.ReadTokenFile). A file that fails its checks
// leaves tracing off rather than exporting without the credential the
// collector expects.
func startTracing(cfg *config.Config, log *logging.Logger) (*ccbserver.Tracing, func()) {
	stop := func() {}
	endpoint := configString(cfg, "CCB_OTEL_ENDPOINT", "")
	if endpoint == "" {
		return nil, stop
	}
	ratio := 0.0
	if v := configString(cfg, "CCB_OTEL_SAMPLE_RATIO", ""); v != "" {
		r, err := strconv.ParseFloat(v, 64)
		if err != nil || r < 0 || r > 1 {
			log.Error(logging.DestinationGeneral, "tracing disabled: CCB_OTEL_SAMPLE_RATIO must be a number in [0,1]", "value", v)
			return nil, stop
		}
		ratio = r
	}
	var token string
	if path := configString(cfg, "CCB_OTEL_TOKEN_FILE", ""); path != "" {
		var err error
		if token, err = tracing.ReadTokenFile(path); err != nil {
			// err names the path and the problem, never the file's contents.
			log.Error(logging.DestinationGeneral, "tracing disabled: CCB_OTEL_TOKEN_FILE unusable",
				"file", path, "error", err.Error())
			return nil, stop
		}
	}
	trusted := tokenList(configString(cfg, "CCB_OTEL_TRUSTED_PEERS", ""))
	p, err := tracing.Start(context.Background(), tracing.Config{
		Endpoint:       endpoint,
		SampleRatio:    ratio,
		Token:          token,
		ServiceVersion: buildVersion(),
		HostName:       configString(cfg, "FULL_HOSTNAME", ""),
		TrustedPeers:   trusted,
		OnError: func(err error) {
			log.Warn(logging.DestinationGeneral, "tracing export error", "error", err.Error())
		},
	})
	if err != nil {
		log.Error(logging.DestinationGeneral, "tracing disabled: CCB_OTEL_ENDPOINT unusable",
			"endpoint", endpoint, "error", err.Error())
		return nil, stop
	}
	log.Info(logging.DestinationGeneral, "OpenTelemetry tracing enabled",
		"export", p.TracesURL, "sample_ratio", ratio, "bearer_token", token != "",
		"trusted_peers", len(trusted))
	if token != "" && strings.HasPrefix(p.TracesURL, "http://") {
		log.Warn(logging.DestinationGeneral, "CCB_OTEL_TOKEN_FILE is set but the endpoint is http://: the bearer token is sent unencrypted",
			"export", p.TracesURL)
	}
	return p.Hooks(), func() {
		ctx, cancel := context.WithTimeout(context.Background(), tracingShutdownTimeout)
		defer cancel()
		if err := p.Shutdown(ctx); err != nil {
			log.Warn(logging.DestinationGeneral, "tracing shutdown", "error", err.Error())
		}
	}
}

// buildVersion is the module version the binary was built from, or "" for a
// development build.
func buildVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "(devel)" {
		return ""
	}
	return bi.Main.Version
}
