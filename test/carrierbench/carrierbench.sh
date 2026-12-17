#!/bin/sh
# Compare the carrier transports over slow, lossy and bloated networks.
#
#   sudo carrierbench.sh            on one Linux machine, in network namespaces
#   sudo REMOTE='ssh root@B' SERVER=B.example IFACE=eth1 REMOTE_IFACE=eth1 \
#        carrierbench.sh            between this machine and B
#
# It needs ip and tc (iproute2), ethtool, and the carrierbench program:
#   CGO_ENABLED=0 go build -o carrierbench ./test/carrierbench
# found beside this script or named by BENCH (on B, by REMOTE_BENCH). Between
# two machines it adds delay, loss and a rate to ALL traffic leaving IFACE at
# each end, ssh included, and takes that away when it ends. Use an interface
# that carries nothing else, or NETWORKS=direct, which changes nothing.
#
# Settings, with their defaults:
#   NETWORKS  each RTT_MS:LOSS_PERCENT:QUEUE_MS[:MBIT_PER_SECOND], at 1 Gbit/s
#             unless it says; or "direct"
#   VARIANTS  ws     the WebSocket carrier as it is
#             ws1    the same with yamux stream windows of 1 MiB, not 256 KiB
#             ws8    and of 8 MiB
#             bbr, bbr1, bbr8    those with BBR and fq at both ends
#             two, two1, two8    two WebSockets: the bulk flows on one, the rest on the other
#             wt     the WebTransport carrier
#   FLOWS     bulk flows in each direction, at once; UP+DOWN if not the same
#   REPEAT, SECONDS_EACH, WARM
#   EVERY     time between requests; SERIAL=1 waits for each answer before the next
#   OUT       directory for the results
set -eu

NETWORKS=${NETWORKS:-"20:0:20 20:0.1:20 20:1:20 80:0:20 80:0.1:20 80:1:20 20:0:500 80:0:500"}
VARIANTS=${VARIANTS:-"ws two bbr ws8 two8 bbr8 wt"}
FLOWS=${FLOWS:-"1 8"}
REPEAT=${REPEAT:-3}
SECONDS_EACH=${SECONDS_EACH:-5}
WARM=${WARM:-3}
EVERY=${EVERY:-20ms}
SERIAL=${SERIAL:-}
OUT=${OUT:-./carrierbench-results}
BENCH=${BENCH:-$(dirname "$0")/carrierbench}
REMOTE_BENCH=${REMOTE_BENCH:-$BENCH}
PORT=${PORT:-7443}
REMOTE=${REMOTE:-}

[ "$(id -u)" = 0 ] || { echo "carrierbench.sh: run it as root" >&2; exit 1; }
[ -x "$BENCH" ] || { echo "carrierbench.sh: no program at $BENCH" >&2; exit 1; }
mkdir -p "$OUT"
results=$OUT/results.json
: >"$results"

# The namespaces: client - a - b - server. Each router's inner side is the
# bottleneck and its queue, and its outer side the delay and the loss, so that
# neither is felt by the sender's own queues. The ends keep their
# segmentation offloads, and the routers see single packets.
if [ -z "$REMOTE" ]; then
	mode=namespaces
	SERVER=10.99.3.2
	LOCAL="ip netns exec ccbbench-client"
	REMOTE="ip netns exec ccbbench-server"
	IFACE=cli0 REMOTE_IFACE=srv0
else
	mode=machines
	LOCAL=
	: "${SERVER:?the address of the other machine}"
	[ "$NETWORKS" = direct ] || : "${IFACE:?the interface towards the other machine}" "${REMOTE_IFACE:?its interface towards this one}"
fi

server_pid=
saved_cc=
cleanup() {
	trap - EXIT INT TERM
	[ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true
	if [ "$mode" = namespaces ]; then
		for ns in client a b server; do ip netns del "ccbbench-$ns" 2>/dev/null || true; done
	else
		$REMOTE "pkill -f '[c]arrierbench server $PORT,' || true" || true
		[ -z "$saved_cc" ] || sysctl -qw "net.ipv4.tcp_congestion_control=$saved_cc" || true
		unshape
	fi
}

namespaces() {
	for ns in client a b server; do
		ip netns add "ccbbench-$ns"
		ip -n "ccbbench-$ns" link set lo up
	done
	link client cli0 10.99.1.2 a a0 10.99.1.1
	link a a1 10.99.2.1 b b1 10.99.2.2
	link b b0 10.99.3.1 server srv0 10.99.3.2
	ip -n ccbbench-client route add default via 10.99.1.1
	ip -n ccbbench-server route add default via 10.99.3.1
	ip -n ccbbench-a route add 10.99.3.0/24 via 10.99.2.2
	ip -n ccbbench-b route add 10.99.1.0/24 via 10.99.2.1
	for ns in a b; do ip netns exec "ccbbench-$ns" sysctl -qw net.ipv4.ip_forward=1; done
	for d in "a a0" "a a1" "b b0" "b b1"; do
		set -- $d
		ip netns exec "ccbbench-$1" ethtool -K "$2" tso off gso off gro off tx-udp-segmentation off >/dev/null 2>&1 || true
	done
	# A network card gathers what it receives; a veth must be told to.
	$LOCAL ethtool -K cli0 gro on >/dev/null 2>&1 || true
	$REMOTE ethtool -K srv0 gro on >/dev/null 2>&1 || true
}

link() { # NS DEV ADDR NS DEV ADDR
	ip link add name "$2" netns "ccbbench-$1" type veth peer name "$5" netns "ccbbench-$4"
	ip -n "ccbbench-$1" addr add "$3/24" dev "$2"
	ip -n "ccbbench-$4" addr add "$6/24" dev "$5"
	ip -n "ccbbench-$1" link set "$2" up
	ip -n "ccbbench-$4" link set "$5" up
}

# A network RTT:LOSS:QUEUE[:RATE].
shape() {
	IFS=: read -r rtt loss queue rate <<-END
		$1
	END
	rate=${rate:-1000}
	half=$((rtt / 2))
	bytes=$((rate * 125 * queue))
	bottleneck="tbf rate ${rate}mbit burst 32k limit $bytes"
	far="netem delay ${half}ms loss ${loss}% limit 200000"
	if [ "$mode" = namespaces ]; then
		ip netns exec ccbbench-a tc qdisc replace dev a1 root $bottleneck
		ip netns exec ccbbench-b tc qdisc replace dev b1 root $bottleneck
		ip netns exec ccbbench-a tc qdisc replace dev a0 root $far
		ip netns exec ccbbench-b tc qdisc replace dev b0 root $far
		return
	fi
	unshape
	# Single packets, or the loss would be of 64 KiB at a time.
	ethtool -K "$IFACE" tso off gso off gro off
	$REMOTE "ethtool -K $REMOTE_IFACE tso off gso off gro off; tc qdisc add dev $REMOTE_IFACE root handle 1: $far && tc qdisc add dev $REMOTE_IFACE parent 1: $bottleneck"
	tc qdisc add dev "$IFACE" root handle 1: $far
	tc qdisc add dev "$IFACE" parent 1: $bottleneck
}

unshape() {
	[ "$mode" = machines ] && [ "$NETWORKS" != direct ] || return 0
	tc qdisc del dev "$IFACE" root 2>/dev/null || true
	ethtool -K "$IFACE" tso on gso on gro on 2>/dev/null || true
	$REMOTE "tc qdisc del dev $REMOTE_IFACE root; ethtool -K $REMOTE_IFACE tso on gso on gro on" 2>/dev/null || true
}

# congestion NAME QDISC: what the client's sockets and, in the namespaces, both
# ends' interfaces use. Between two machines BBR paces itself, since the
# interfaces carry the network's own queues.
congestion() {
	$LOCAL sysctl -qw "net.ipv4.tcp_congestion_control=$1"
	if [ "$mode" = namespaces ]; then
		$LOCAL tc qdisc replace dev cli0 root $2
		$REMOTE tc qdisc replace dev srv0 root $2
	fi
}

run() { # NETWORK FLOWS VARIANT
	carrier=ws window=262144 port=$PORT cc=$default_cc qdisc="pfifo limit 10000"
	case $3 in
	*8) window=8388608 port=$((PORT + 1)) ;;
	*1) window=1048576 port=$((PORT + 4)) ;;
	esac
	case $3 in
	two*) carrier=ws2 ;;
	wt) carrier=wt ;;
	bbr*) cc=bbr qdisc=fq port=$((port + 2)) ;;
	esac
	case $2 in
	*+*) up=${2%+*} down=${2#*+} ;;
	*) up=$2 down=$2 ;;
	esac
	congestion "$cc" "$qdisc"
	$LOCAL "$BENCH" client -connect "$SERVER:$port" -carrier $carrier -window $window -up "$up" -down "$down" \
		-every "$EVERY" ${SERIAL:+-serial} -warm "${WARM}s" -time "${SECONDS_EACH}s" -wait 30s -variant "$3" -scenario "$1" >>"$results"
}

default_cc=cubic
trap cleanup EXIT
trap 'exit 1' INT TERM
[ "$mode" = machines ] || { cleanup; trap cleanup EXIT; namespaces; }

modprobe tcp_bbr 2>/dev/null || true
modprobe sch_fq 2>/dev/null || true
serve="$PORT,262144 $((PORT + 1)),8388608 $((PORT + 4)),1048576"
bbr=yes
grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control || bbr=
if [ "$mode" = machines ]; then
	saved_cc=$(cat /proc/sys/net/ipv4/tcp_congestion_control)
	$REMOTE "modprobe tcp_bbr; grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control" 2>/dev/null || bbr=
fi
if [ -n "$bbr" ]; then
	serve="$serve $((PORT + 2)),262144,bbr $((PORT + 3)),8388608,bbr $((PORT + 6)),1048576,bbr"
else
	echo "carrierbench.sh: no BBR in this kernel; its variants are left out" >&2
	VARIANTS=$(for v in $VARIANTS; do case $v in (bbr*) ;; (*) echo "$v" ;; esac; done)
fi

{
	date
	uname -a
	echo "networks: $NETWORKS"
	for k in net.core.rmem_max net.core.wmem_max net.ipv4.tcp_rmem net.ipv4.tcp_wmem; do
		$LOCAL sysctl "$k" 2>/dev/null || true
	done
	cat /proc/loadavg
} >"$OUT/about.txt"

$REMOTE $REMOTE_BENCH server $serve >"$OUT/server.log" 2>&1 &
server_pid=$!
n=0
until grep -q ready "$OUT/server.log"; do
	n=$((n + 1))
	[ $n -le 60 ] || { echo "carrierbench.sh: the server did not start:" >&2; cat "$OUT/server.log" >&2; exit 1; }
	sleep 1
done

# The variants take turns, so that what else the machine does falls on all.
i=0
while [ $i -lt "$REPEAT" ]; do
	i=$((i + 1))
	for net in $NETWORKS; do
		[ "$net" = direct ] || shape "$net"
		for n in $FLOWS; do
			for v in $VARIANTS; do
				echo "run $i of $REPEAT: $net, $n flows, $v" >&2
				run "$net" "$n" "$v"
			done
		done
	done
done
cat /proc/loadavg >>"$OUT/about.txt"
"$BENCH" report "$results" | tee "$OUT/report.txt"
