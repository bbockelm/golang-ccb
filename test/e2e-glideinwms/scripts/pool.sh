#!/bin/bash
# The pool's central manager and the outside htc-ccb, behind the host's
# shared port. The access point is a separate host (ap.sh).
set -euo pipefail
. /opt/e2e/common.sh

out=/shared/pool
mkdir -p "$out"

condor_config 172.31.210.10 "MASTER, COLLECTOR, NEGOTIATOR"

# What the document tells a pool administrator to add to the CCB host.
cat > /etc/condor/config.d/60-ccb-carrier.conf <<CFG
DAEMON_LIST = \$(DAEMON_LIST), CCB
DC_DAEMON_LIST = \$(DC_DAEMON_LIST) +CCB

CCB_CARRIER_LISTEN = wss://0.0.0.0:443/ccb/tunnel
CCB_CARRIER_TLS_CERT = /etc/condor/ccb/tls.crt
CCB_CARRIER_TLS_KEY = /etc/condor/ccb/tls.key

CCB_OUTBOUND_PROXY = True
CCB_OUTBOUND_TARGET_ALLOWLIST = ${POOL_SUBNET:-172.31.210.0/24}, pool.test, ap.test

CCB_DEBUG = D_FULLDEBUG
CFG

# The pool's signing key, and the frontend's credential for this pool.
make_key /etc/condor/passwords.d/POOL
condor_token_create -identity vofrontend_service@pool.test -key POOL > "$out/frontend.idtoken"
# The frontend signs glidein tokens with the pool's key.
cp /etc/condor/passwords.d/POOL "$out/POOL"

# The carrier's certificate, from a test CA the glideins are given.
mkdir -p /etc/condor/ccb
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=e2e test CA" \
	-keyout /etc/condor/ccb/ca.key -out /etc/condor/ccb/ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=ccb.pool.test" \
	-keyout /etc/condor/ccb/tls.key -out /etc/condor/ccb/tls.csr 2>/dev/null
openssl x509 -req -in /etc/condor/ccb/tls.csr -days 2 \
	-CA /etc/condor/ccb/ca.pem -CAkey /etc/condor/ccb/ca.key -CAcreateserial \
	-extfile <(printf 'subjectAltName=DNS:ccb.pool.test\n') -out /etc/condor/ccb/tls.crt 2>/dev/null
chown condor:condor /etc/condor/ccb/tls.key
cp /etc/condor/ccb/ca.pem "$out/ca.pem"
touch "$out/ready"

condor_start
follow_logs /var/log/condor/*Log
