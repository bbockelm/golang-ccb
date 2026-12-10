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
