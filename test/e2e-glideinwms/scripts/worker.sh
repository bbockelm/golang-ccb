#!/bin/bash
# The worker node. Its network has no gateway: the site CE and squid are the
# only things it can reach.
set -euo pipefail
. /opt/e2e/common.sh

out=/shared/worker
mkdir -p "$out"

# Record what the node can reach before anything else runs. If a direct path
# to the pool exists, every later assertion is vacuous.
check() {
	if getent hosts pool.test >/dev/null || getent hosts ccb.pool.test >/dev/null || getent hosts ap.test >/dev/null; then
		echo "resolves pool names"; return
	fi
	for target in $POOL_IP:443 $POOL_IP:9618 $AP_IP:9618; do
		if timeout 3 bash -c "</dev/tcp/${target%:*}/${target#*:}" 2>/dev/null; then
			echo "reached $target directly"; return
		fi
	done
	echo ok
}
check > "$out/isolation"
log "isolation: $(cat "$out/isolation")"

wait_for /shared/site/ready
mkdir -p /etc/condor/tokens.d
cp /shared/site/worker.idtoken /etc/condor/tokens.d/worker.idtoken
chmod 600 /etc/condor/tokens.d/worker.idtoken

cat > /etc/condor/config.d/20-worker.conf <<CFG
CONDOR_HOST = site.test
COLLECTOR_HOST = site.test:9618
TRUST_DOMAIN = site.test
UID_DOMAIN = site.test
FILESYSTEM_DOMAIN = site.test
DAEMON_LIST = MASTER, STARTD
PRIVATE_NETWORK_NAME = hpc.site.test
SEC_DEFAULT_AUTHENTICATION_METHODS = FS, IDTOKENS
ALLOW_READ = *
ALLOW_WRITE = condor@site.test, root@site.test, condor_pool@site.test
ALLOW_DAEMON = condor@site.test, root@site.test, condor_pool@site.test
ALLOW_NEGOTIATOR = condor_pool@site.test, condor@site.test
NUM_CPUS = 2
# The site's proxy, as the batch system hands it to every job.
STARTER_JOB_ENVIRONMENT = "http_proxy=$SITE_PROXY"
CFG

log "starting the worker"
condor_master
sleep 2
follow_logs /var/log/condor/MasterLog /var/log/condor/StartLog /var/log/condor/StarterLog
