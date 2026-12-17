# Multi-stage build for the standalone Go HTCondor Connection Broker (CCB).
#
# htc-ccb is a self-contained, pure-Go server: it re-implements the CCB wire
# protocol and reads HTCondor configuration/credentials directly, so it does not
# need the HTCondor binaries installed to run. modernc.org/sqlite is cgo-free, so
# we build a fully static binary and ship it on a minimal distroless base.
#
# Build:
#   docker build -t htc-ccb .
# Run (advertise a reachable address; mount config + pool signing key):
#   docker run --rm -p 9618:9618 \
#     -e CONDOR_CONFIG=/etc/condor/condor_config \
#     -v /etc/condor:/etc/condor:ro \
#     htc-ccb -listen :9618 -public <public-host>:9618

# ---- build stage ----
#
# Pinned to the BUILD platform and cross-compiled with GOOS/GOARCH rather than
# emulated. A multi-arch `docker buildx --platform linux/amd64,linux/arm64`
# would otherwise run the arm64 compile under QEMU, which for a Go build is
# minutes of emulated work for a toolchain that cross-compiles natively in
# seconds. BuildKit sets BUILDPLATFORM/TARGETOS/TARGETARCH itself, so a plain
# `docker build .` still works and simply targets the host.
FROM --platform=$BUILDPLATFORM golang:1.27 AS build

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

# Download modules first so the layer caches unless go.mod/go.sum change.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Static, stripped, reproducible binaries. buildvcs=false because .git is not in
# the build context (see .dockerignore).
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -buildvcs=false -ldflags="-s -w" \
    -o /out/ ./cmd/htc-ccb ./cmd/htc-ccb-vpn

# The runtime stage has no dynamic loader and no libc, so a cgo binary would
# build here and then fail to exec with an error naming neither. Read the
# binary rather than trust the variable above.
#
# Safe to run on the build platform even for a cross-built binary: the script
# inspects `go version -m` and the ELF headers, and never executes what it
# checks.
RUN ./packaging/check-static.sh /out/htc-ccb /out/htc-ccb-vpn

# ---- runtime stage ----
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/htc-ccb /usr/local/bin/htc-ccb
# Run in place of the broker, as root, as Docker's network driver for jobs
# (docs/JOB_VPN.md).
COPY --from=build /out/htc-ccb-vpn /usr/local/bin/htc-ccb-vpn

# Default CCB control port. Override the advertised address with -public and the
# configuration/credentials location with CONDOR_CONFIG at run time.
EXPOSE 9618

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/htc-ccb"]
CMD ["-listen", ":9618"]
