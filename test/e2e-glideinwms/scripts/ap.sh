#!/bin/bash
# The access point: a schedd on its own host, behind the host's shared port.
# Runs the assertions once it is up; the container's exit status is theirs.
set -euo pipefail
. /opt/e2e/common.sh

wait_for /shared/pool/ready
condor_config 172.31.210.11 "MASTER, SCHEDD"

# Before 26.3.0 a schedd reaches a tunneled startd only while it is itself
# behind a CCB. Under the shared port, condor_shared_port registers with it on
# behalf of every daemon on the host.
if ap_version_before_26_3; then
	log "HTCondor $(condor_version | awk 'NR==1{print $2}'): the access point behind the pool's CCB"
	cat > /etc/condor/config.d/30-ap-behind-ccb.conf <<CFG
CCB_ADDRESS = \$(COLLECTOR_HOST)
PRIVATE_NETWORK_NAME = ap.test
CFG
fi

install -m 0600 /shared/pool/POOL /etc/condor/passwords.d/POOL
condor_start

if [[ "${1:-}" == "--no-test" || -n "${E2E_NO_TEST:-}" ]]; then
	follow_logs /var/log/condor/*Log
fi
exec /usr/local/bin/glideinwms-e2e.test -test.v -test.timeout=40m
