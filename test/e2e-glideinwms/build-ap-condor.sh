#!/bin/bash
# Produces test/e2e-glideinwms/.ap-condor/condor-ap.tar.gz, the HTCondor the
# test's access point and central manager run.
#
# The access point reaches a tunneled startd through a nested CCB contact,
# which needs HTCondor 26.3.0 or later. Until that is released, build it from
# a source checkout:
#
#   ./build-ap-condor.sh /path/to/htcondor [ref]      # default ref: origin/main
#
# Once 26.3.0 is published, download it instead:
#
#   ./build-ap-condor.sh --release 26.3.0
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out="$here/.ap-condor"
mkdir -p "$out"

case "$(uname -m)" in
	arm64|aarch64) arch=aarch64 ;;
	*) arch=x86_64 ;;
esac

if [[ "${1:-}" == "--release" ]]; then
	version=${2:?usage: $0 --release VERSION}
	series="${version%.*}"; series="${series%.*}.x"
	url="https://htcss-downloads.chtc.wisc.edu/tarball/${series}/${version}/release/condor-${version}-${arch}_AlmaLinux9-stripped.tar.gz"
	curl -fL -o "$out/condor-ap.tar.gz" "$url"
	echo "$url" > "$out/SOURCE"
	exit 0
fi

src=${1:?usage: $0 /path/to/htcondor [ref] | --release VERSION}
ref=${2:-origin/main}
image="htcondor/nmi-build:${arch}_AlmaLinux9-26010001"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git -C "$src" archive "$ref" | tar -x -C "$work"
echo "$(git -C "$src" rev-parse "$ref") ($ref)" > "$out/SOURCE"

docker volume create htcondor-ap-build >/dev/null
docker run --rm -u 0 \
	-v "$work":/src:ro -v htcondor-ap-build:/work -v "$out":/out \
	"$image" bash -euxc '
		export CC=/opt/rh/gcc-toolset-15/root/usr/bin/gcc CXX=/opt/rh/gcc-toolset-15/root/usr/bin/g++
		rm -rf /work/src /work/release && cp -a /src /work/src
		mkdir -p /work/build && cd /work/build
		cmake -GNinja -DWITH_VOMS:bool=false -DWITH_LIBVIRT:bool=false \
			-DWITH_PYTHON_BINDINGS:bool=false -DBUILD_TESTING:bool=false \
			-DCMAKE_INSTALL_PREFIX=/work/release/condor /work/src
		ninja install
		find /work/release -type f -perm -u+x -exec sh -c "file -b \"\$1\" | grep -q ELF && strip --strip-unneeded \"\$1\"" _ {} \;
		tar -C /work/release -czf /out/condor-ap.tar.gz condor
	'
