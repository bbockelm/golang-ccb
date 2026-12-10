# Shared by the role scripts.

log() { echo "[$(hostname -s) $(date +%T)] $*"; }

# wait_for FILE...: block until every file exists.
wait_for() {
	local f
	for f in "$@"; do
		until [[ -e "$f" ]]; do sleep 2; done
	done
}

# The address this container has on the given /24, e.g. 172.31.211.
addr_on() {
	ip -4 -o addr show | awk -v p="$1." '{split($4,a,"/"); if (index(a[1],p)==1) print a[1]}' | head -1
}

# A signing key. HTCondor and GlideinWMS read it as text.
make_key() {
	mkdir -p "$(dirname "$1")"
	openssl rand -hex 32 > "$1"
	chmod 600 "$1"
}

# Keep the container alive, showing the logs that explain a failure.
follow_logs() {
	exec tail -n +1 -F "$@" 2>/dev/null
}

# condor_config IP DAEMON_LIST: HTCondor from the tarball, laid over the RPM's
# configuration, with the pool's security policy. A release tarball has the
# RPM's layout; a source build has lib and libexec.
condor_config() {
	local lib libexec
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
DAEMON_LIST = $2
NETWORK_INTERFACE = $1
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
}

# condor_start: the pool's daemons' token, the directories, and the master.
# The pool's key must already be in passwords.d.
condor_start() {
	condor_token_create -identity condor@pool.test -key POOL > /etc/condor/tokens.d/condor
	chmod 600 /etc/condor/tokens.d/condor
	mkdir -p /var/log/condor /var/lib/condor/spool /var/lib/condor/execute /var/run/condor /var/lock/condor
	chown -R condor:condor /var/log/condor /var/lib/condor /var/run/condor /var/lock/condor
	log "starting HTCondor $(condor_version | head -1)"
	condor_master
}

# ap_version_before_26_3: whether this HTCondor needs to be behind a CCB to
# reach a tunneled startd.
ap_version_before_26_3() {
	local major minor
	read -r major minor < <(condor_version | awk 'NR==1{split($2, v, "."); print v[1], v[2]}')
	(( major < 26 || (major == 26 && minor < 3) ))
}
