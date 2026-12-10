#!/bin/bash
# The site's CE: a schedd that accepts the factory's glideins over Condor-C
# and runs them on the worker. It is on both networks, as a login node is.
set -euo pipefail
. /opt/e2e/common.sh

out=/shared/site
mkdir -p "$out"
pub=$(addr_on 172.31.210)
hpc=$(addr_on 172.31.211)

cat > /etc/condor/config.d/20-site.conf <<CFG
CONDOR_HOST = site.test
COLLECTOR_HOST = site.test:9618
TRUST_DOMAIN = site.test
UID_DOMAIN = site.test
FILESYSTEM_DOMAIN = site.test
DAEMON_LIST = MASTER, COLLECTOR, NEGOTIATOR, SCHEDD
NEGOTIATOR_INTERVAL = 20

# The factory reaches the schedd on pub; the worker reaches it on hpc.
NETWORK_INTERFACE = $pub
PRIVATE_NETWORK_INTERFACE = $hpc
PRIVATE_NETWORK_NAME = hpc.site.test

SEC_DEFAULT_AUTHENTICATION_METHODS = FS, IDTOKENS
ALLOW_READ = *
ALLOW_WRITE = gfactory@site.test, condor@site.test, root@site.test
ALLOW_DAEMON = condor@site.test, root@site.test, condor_pool@site.test
ALLOW_NEGOTIATOR = condor@site.test, root@site.test
ALLOW_ADMINISTRATOR = condor@site.test, root@site.test
CFG

make_key /etc/condor/passwords.d/POOL
condor_token_create -identity gfactory@site.test -key POOL > "$out/gfactory.idtoken"
condor_token_create -identity condor_pool@site.test -key POOL > "$out/worker.idtoken"
touch "$out/ready"

log "starting the site CE"
condor_master
sleep 2
follow_logs /var/log/condor/MasterLog /var/log/condor/SchedLog /var/log/condor/ShadowLog
