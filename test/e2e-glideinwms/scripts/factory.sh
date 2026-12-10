#!/bin/bash
# The GlideinWMS factory. Stock configuration apart from its one entry, the
# site CE; it knows nothing about htc-ccb.
set -euo pipefail
. /opt/e2e/common.sh

out=/shared/factory
mkdir -p "$out"

cat > /etc/condor/config.d/95-e2e.conf <<'CFG'
TRUST_DOMAIN = factory.test
SEC_DEFAULT_AUTHENTICATION_METHODS = FS, IDTOKENS
SEC_CLIENT_AUTHENTICATION_METHODS = FS, IDTOKENS
CFG

make_key /etc/condor/passwords.d/POOL
condor_token_create -identity vofrontend_service@factory.test -key POOL > "$out/frontend.idtoken"
touch "$out/ready"

# The site CE's credential for this factory's glidein submissions.
wait_for /shared/site/ready
tokens=/var/lib/gwms-factory/.condor/tokens.d
mkdir -p "$tokens"
cp /shared/site/gfactory.idtoken "$tokens/site.idtoken"
chown -R gfactory:gfactory /var/lib/gwms-factory/.condor
chmod 700 "$tokens"; chmod 600 "$tokens/site.idtoken"

mkdir -p /var/log/condor /var/lib/condor /var/run/condor /var/lock/condor
chown -R condor:condor /var/log/condor /var/lib/condor /var/run/condor /var/lock/condor
log "starting HTCondor"
condor_master
httpd -k start
until condor_status -collector >/dev/null 2>&1; do sleep 2; done

log "starting the factory"
gwms-factory upgrade
gwms-factory start
# The frontend's startup check queries this collector.
touch "$out/running"
follow_logs /var/log/gwms-factory/server/factory/factory.err.log \
	/var/log/gwms-factory/server/factory/group_0.err.log \
	/var/log/condor/GridManagerLog.schedd_glideins2.gfactory
