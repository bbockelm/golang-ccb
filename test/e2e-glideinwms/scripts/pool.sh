#!/bin/bash
# The pool: central manager, access point, and the outside htc-ccb. Runs the
# assertions once everything is up; the container's exit status is theirs.
set -euo pipefail
. /opt/e2e/common.sh

out=/shared/pool
mkdir -p "$out"

# HTCondor from the tarball, laid over the RPM's configuration. A release
# tarball has the RPM's layout; a source build has lib and libexec.
if [[ -d /usr/local/condor/lib64/condor ]]; then
	lib=lib64/condor libexec=libexec/condor
else
	lib=lib libexec=libexec
fi
cat > /etc/condor/config.d/10-tarball.conf <<CFG
RELEASE_DIR = /usr/local/condor
BIN = \$(RELEASE_DIR)/bin
SBIN = \$(RELEASE_DIR)/sbin
LIB = \$(RELEASE_DIR)/$lib
LIBEXEC = \$(RELEASE_DIR)/$libexec
CFG

cat > /etc/condor/config.d/20-pool.conf <<CFG
CONDOR_HOST = pool.test
COLLECTOR_HOST = pool.test:9618
TRUST_DOMAIN = pool.test
UID_DOMAIN = pool.test
FILESYSTEM_DOMAIN = pool.test
DAEMON_LIST = MASTER, COLLECTOR, NEGOTIATOR, SCHEDD
USE_SHARED_PORT = True
NETWORK_INTERFACE = 172.31.210.10
NEGOTIATOR_INTERVAL = 20
SCHEDD_INTERVAL = 15

SEC_DEFAULT_AUTHENTICATION_METHODS = FS, IDTOKENS
SEC_DEFAULT_ENCRYPTION = REQUIRED
SEC_DEFAULT_INTEGRITY = REQUIRED

ALLOW_READ = *
ALLOW_WRITE = *@pool.test
ALLOW_DAEMON = condor@pool.test, root@pool.test, vofrontend_service@pool.test
ALLOW_NEGOTIATOR = condor@pool.test, root@pool.test
ALLOW_ADMINISTRATOR = condor@pool.test, root@pool.test
# Glideins authenticate with the IDTOKEN the frontend mints for them:
# <GLIDEIN_Site>@frontend.test.
ALLOW_ADVERTISE_STARTD = *@frontend.test
ALLOW_ADVERTISE_MASTER = *@frontend.test, condor@pool.test, root@pool.test
ALLOW_ADVERTISE_SCHEDD = condor@pool.test, root@pool.test
CFG

# Before 26.3.0 a daemon reaches a tunneled startd only while it is itself
# behind a CCB, and then only through a broker with a port of its own: such a
# schedd cannot follow a nested contact through a shared-port address. From
# 26.3.0 the broker sits behind the host's shared port.
read -r major minor patch < <(condor_version | awk 'NR==1{split($2, v, "."); print v[1], v[2], v[3]}')
if (( major < 26 || (major == 26 && minor < 3) )); then
	log "HTCondor $major.$minor.$patch: the CCB on port 9619, with the schedd and shadows behind it"
	ccb_args="CCB_ARGS = -listen 0.0.0.0:9619 -public ccb.pool.test:9619"
	echo "ccb.pool.test:9619" > "$out/outside-ccb"
	# Off the shared port, or condor_shared_port registers with the CCB in
	# their place and they never learn their CCB contact.
	cat > /etc/condor/config.d/30-ap-behind-ccb.conf <<CFG
SCHEDD.USE_SHARED_PORT = False
SHADOW.USE_SHARED_PORT = False
SCHEDD.CCB_ADDRESS = ccb.pool.test:9619
SHADOW.CCB_ADDRESS = ccb.pool.test:9619
PRIVATE_NETWORK_NAME = pool.test
CFG
else
	log "HTCondor $major.$minor.$patch: the CCB behind the shared port"
	ccb_args=""
	echo "172.31.210.10:9618?" > "$out/outside-ccb"
fi

# What the document tells a pool administrator to add to the CCB host.
cat > /etc/condor/config.d/60-ccb-carrier.conf <<CFG
DAEMON_LIST = \$(DAEMON_LIST), CCB
DC_DAEMON_LIST = \$(DC_DAEMON_LIST) +CCB
$ccb_args

CCB_CARRIER_LISTEN = wss://0.0.0.0:443/ccb/tunnel
CCB_CARRIER_TLS_CERT = /etc/condor/ccb/tls.crt
CCB_CARRIER_TLS_KEY = /etc/condor/ccb/tls.key

CCB_OUTBOUND_PROXY = True
CCB_OUTBOUND_TARGET_ALLOWLIST = ${POOL_SUBNET:-172.31.210.0/24}, pool.test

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

mkdir -p /var/log/condor /var/lib/condor/spool /var/lib/condor/execute /var/run/condor /var/lock/condor
chown -R condor:condor /var/log/condor /var/lib/condor /var/run/condor /var/lock/condor
log "starting HTCondor $(condor_version | head -1)"
condor_master

if [[ "${1:-}" == "--no-test" || -n "${E2E_NO_TEST:-}" ]]; then
	follow_logs /var/log/condor/*Log
fi
exec /usr/local/bin/glideinwms-e2e.test -test.v -test.timeout=40m
