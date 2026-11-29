//go:build notracing

package main

import (
	"github.com/htcondor/golang-htcondor/config"
	"github.com/htcondor/golang-htcondor/logging"

	ccbserver "github.com/bbockelm/golang-ccb"
)

// startTracing in a build without tracing (-tags notracing). The OTLP exporter
// brings in protobuf and gRPC and adds about 10 MB to the binary, which matters
// for a broker staged over SSH; such a build leaves it out and says so if the
// configuration asks for it.
func startTracing(cfg *config.Config, log *logging.Logger) (*ccbserver.Tracing, func()) {
	if configString(cfg, "CCB_OTEL_ENDPOINT", "") != "" {
		log.Warn(logging.DestinationGeneral, "CCB_OTEL_ENDPOINT is set, but this htc-ccb was built without tracing (-tags notracing)")
	}
	return nil, func() {}
}
