#!/bin/sh
# check-asn-pin.sh: the asn module the root module requires is the one in ./asn.
#
# The broker is built and tested against the asn module its go.mod requires, which comes
# from the module proxy, not from ./asn. A change to ./asn that the root module does not
# pin would ship a broker tested against other code than the tree holds. A change to ./asn
# is published (merged, or pinned at its commit's pseudo-version) and then required here;
# see docs/DEVELOPING.md.
set -eu
cd "$(dirname "$0")/.."
mod=github.com/bbockelm/golang-ccb/asn
ver=$(go list -m -f '{{.Version}}' "$mod")
go mod download "$mod@$ver"
dir=$(go list -m -f '{{.Dir}}' "$mod")
if [ -z "$dir" ] || [ ! -d "$dir" ]; then
	echo "check-asn-pin: $mod@$ver is not in the module cache" >&2
	exit 1
fi
# A module zip carries the repository's LICENSE when the module has none of its own. The
# module's own tests are no part of what the root module builds or tests with.
if ! diff -r --exclude=LICENSE --exclude='*_test.go' "$dir" asn; then
	echo "check-asn-pin: ./asn differs from $mod@$ver, which the root module requires." >&2
	echo "Publish the change and require it: go get $mod@<commit>" >&2
	exit 1
fi
echo "check-asn-pin: ./asn is $mod@$ver"
