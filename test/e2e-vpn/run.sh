#!/bin/sh
# Runs the end-to-end tests of jobs' networks (CCB_VPN_SOCKET, htc-ccb-vpn) in
# a Docker of their own, so that nothing is added to the one this uses. Needs
# Go and Docker; extra arguments go to the test binary, e.g. -test.run Plugin.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
name="${VPN_E2E_NAME:-htc-ccb-vpn-e2e}"
image="${VPN_E2E_DIND:-docker:29-dind}"
bin=$(mktemp -d)
trap 'docker rm -f -v "$name" >/dev/null 2>&1 || true; rm -rf "$bin"' EXIT

arch=$(docker version --format '{{.Server.Arch}}')
cd "$here/../.."
export CGO_ENABLED=0 GOOS=linux GOARCH="$arch"
go build -trimpath -o "$bin/htc-ccb" ./cmd/htc-ccb
go build -trimpath -o "$bin/htc-ccb-vpn" ./cmd/htc-ccb-vpn
go test -c -tags vpne2e -o "$bin/vpn-e2e" ./test/e2e-vpn

docker rm -f -v "$name" >/dev/null 2>&1 || true
# The tests start dockerd themselves, to restart it.
docker run -d --privileged --name "$name" --entrypoint sleep "$image" infinity >/dev/null
docker exec "$name" mkdir /e2e
docker cp -q "$bin/." "$name:/e2e/"
docker exec "$name" /e2e/vpn-e2e -test.v -test.timeout 20m "$@"
