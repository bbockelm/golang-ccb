#!/bin/bash
# GlideinWMS custom script: run htc-ccb inside the glidein as the tunnel's
# inside broker, and point the glidein's daemons at it.
#
# Ship it from the frontend as an executable <file> together with the
# htc-ccb tarball (see docs/GLIDEINWMS.md):
#
#   <file absfname="/var/lib/gwms-frontend/htc-ccb/htc-ccb.tar.gz"
#         after_entry="True" const="True" executable="False" untar="True">
#      <untar_options absdir_outattr="HTC_CCB_DIR" cond_attr="TRUE" dir="htc-ccb"/>
#   </file>
#   <file absfname="/var/lib/gwms-frontend/htc-ccb/htc_ccb_setup.sh"
#         after_entry="True" const="True" executable="True"/>
#
# The tarball holds the htc-ccb binary and, optionally, ca.pem: the CA that
# signed the outside broker's certificate, if the system trust store does not
# already have it.
#
# Settings, as frontend group attributes (parameter="True"):
#
#   HTC_CCB_NEXT_HOP   required: the outside broker's carrier endpoint,
#                      e.g. wss://ccb.example.org/ccb/tunnel
#   HTC_CCB_PROXY      the site's HTTP proxy. Default: https_proxy, then
#                      http_proxy, from the glidein's environment
#   HTC_CCB_PORT       loopback port for the broker. Default: a free one
#   HTC_CCB_KEEPALIVE  CCB_CARRIER_KEEPALIVE, seconds
#
# Everything it sets is written to the glidein's HTCondor configuration
# through condor_vars, so the result can be read back with condor_config_val.

glidein_config="$1"

add_config_line_source=$(grep -m1 '^ADD_CONFIG_LINE_SOURCE ' "$glidein_config" | cut -d ' ' -f 2-)
# shellcheck source=/dev/null
. "$add_config_line_source"

error_gen=$(gconfig_get ERROR_GEN_PATH "$glidein_config")
condor_vars_file=$(gconfig_get CONDOR_VARS_FILE "$glidein_config")
export condor_vars_file

fail() {
	echo "htc_ccb_setup.sh: $1" 1>&2
	"$error_gen" -error "htc_ccb_setup.sh" "Config" "$1"
	exit 1
}

# Writes one HTCondor configuration line: glidein_config key, then the knob
# name as it should appear in condor_config, then the value (verbatim, so
# $(MACRO) references survive).
set_knob() {
	local key="$1" knob="$2" value="$3"
	gconfig_add "$key" "$value"
	add_condor_vars_line "$key" C "-" "$knob" N N "-"
}

# GlideinWMS prefixes absdir_outattr: GLIDECLIENT_GROUP_ for a group's files,
# GLIDECLIENT_ for the frontend's global files.
ccb_dir=""
for key in GLIDECLIENT_GROUP_HTC_CCB_DIR GLIDECLIENT_HTC_CCB_DIR HTC_CCB_DIR; do
	ccb_dir=$(gconfig_get "$key" "$glidein_config")
	[[ -n "$ccb_dir" ]] && break
done
[[ -n "$ccb_dir" && -x "$ccb_dir/htc-ccb" ]] || fail "htc-ccb not found; HTC_CCB_DIR='$ccb_dir'"

next_hop=$(gconfig_get HTC_CCB_NEXT_HOP "$glidein_config")
[[ -n "$next_hop" ]] || fail "HTC_CCB_NEXT_HOP is not set"

proxy=$(gconfig_get HTC_CCB_PROXY "$glidein_config")
[[ -n "$proxy" ]] || proxy="${https_proxy:-${HTTPS_PROXY:-${http_proxy:-${HTTP_PROXY:-}}}}"

# Several glideins can share a node, so a fixed port would collide. Pick an
# unused loopback port unless the frontend named one.
port_in_use() {
	local hex
	hex=$(printf '%04X' "$1")
	grep -qiE "^ *[0-9]+: [0-9A-F]+:${hex} [0-9A-F]+:0000 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null
}
port=$(gconfig_get HTC_CCB_PORT "$glidein_config")
if [[ -z "$port" ]]; then
	for _ in $(seq 1 50); do
		candidate=$((20000 + RANDOM % 40000))
		if ! port_in_use "$candidate"; then
			port=$candidate
			break
		fi
	done
	[[ -n "$port" ]] || fail "no free loopback port found for htc-ccb"
fi
addr="127.0.0.1:$port"

# The broker is the master's first daemon. The master starts the next one
# without waiting for it, so -p in CCB_ARGS has the master create the broker's
# port first: the startd's registration then waits for the broker instead of
# failing and retrying a minute later.
daemon_list=$(gconfig_get DAEMON_LIST "$glidein_config")
[[ -n "$daemon_list" ]] || daemon_list="MASTER,STARTD"
case ",${daemon_list// /}," in
*,CCB,*) ;;
*) daemon_list="MASTER,CCB,${daemon_list#MASTER,}" ;;
esac
gconfig_add DAEMON_LIST "$daemon_list"

set_knob HTC_CCB_BINARY CCB "$ccb_dir/htc-ccb"
set_knob HTC_CCB_ARGS CCB_ARGS "-p $port -public $addr"
set_knob HTC_CCB_DC_DAEMON_LIST DC_DAEMON_LIST "+CCB"
set_knob HTC_CCB_LOG CCB_LOG "\$(LOG)/CcbLog"

# The inside broker: reach the outside broker over the carrier and relay this
# node's outbound connections to it. The outside broker's
# CCB_OUTBOUND_TARGET_ALLOWLIST decides where they may go.
set_knob HTC_CCB_NEXT_HOP_KNOB CCB_OUTBOUND_NEXT_HOP "$next_hop"
set_knob HTC_CCB_OUTBOUND_PROXY CCB_OUTBOUND_PROXY "True"
set_knob HTC_CCB_READY_FILE CCB_TUNNEL_READY_FILE "\$(LOG)/ccb_tunnel_ready"
if [[ -n "$proxy" ]]; then
	set_knob HTC_CCB_PROXY_KNOB CCB_CARRIER_PROXY "$proxy"
fi
if [[ -f "$ccb_dir/ca.pem" ]]; then
	set_knob HTC_CCB_CA_FILE CCB_CARRIER_CA_FILE "$ccb_dir/ca.pem"
fi
keepalive=$(gconfig_get HTC_CCB_KEEPALIVE "$glidein_config")
if [[ -n "$keepalive" ]]; then
	set_knob HTC_CCB_KEEPALIVE_KNOB CCB_CARRIER_KEEPALIVE "$keepalive"
fi

# The glidein's daemons reach the broker on loopback and prove who they are
# with FS: the broker cannot verify their IDTOKEN, having no signing key.
# Only this glidein's own account may register or relay through it.
me=$(id -un)
set_knob HTC_CCB_SERVER_METHODS CCB.SEC_DEFAULT_AUTHENTICATION_METHODS "FS"
set_knob HTC_CCB_CLIENT_METHODS CCB.SEC_CLIENT_AUTHENTICATION_METHODS "IDTOKENS"
set_knob HTC_CCB_ALLOW_DAEMON CCB.ALLOW_DAEMON "${me}@*"
set_knob HTC_CCB_ALLOW_READ CCB.ALLOW_READ "${me}@*"
set_knob HTC_CCB_EP_CLIENT_METHODS SEC_CLIENT_AUTHENTICATION_METHODS "\$(SEC_DEFAULT_AUTHENTICATION_METHODS), FS"
# FS authenticates only the client, so the startd sees the broker as
# unauthenticated@unmapped. (The master's family session would identify it,
# but a daemon registers with its CCB on a fresh session, never the family
# one.) GlideinWMS's condor_config template sets
# STARTD.ALLOW_CLIENT, the servers the startd will talk to; add the broker, on
# loopback only. A template without it allows every server already.
work_dir=$(gconfig_get GLIDEIN_WORK_DIR "$glidein_config")
if grep -qE '^[[:space:]]*STARTD\.ALLOW_CLIENT[[:space:]]*=' "$work_dir/condor_config" 2>/dev/null; then
	set_knob HTC_CCB_STARTD_ALLOW_CLIENT STARTD.ALLOW_CLIENT "\$(STARTD.ALLOW_CLIENT), unauthenticated@unmapped/127.0.0.1"
fi

# Both directions go through the local broker. setup_network.sh sets
# CCB_ADDRESS from GLIDEIN_CCB, and may run after this script.
# OUTBOUND_CCB_ADDRESS must be a sinful string: HTCondor connects to it
# without resolving host:port.
gconfig_add GLIDEIN_CCB "$addr"
gconfig_add CCB_ADDRESS "$addr"
add_condor_vars_line CCB_ADDRESS C "-" "+" N N "-"
set_knob HTC_CCB_OUTBOUND_ADDRESS OUTBOUND_CCB_ADDRESS "<$addr>"

"$error_gen" -ok "htc_ccb_setup.sh" "CCBAddress" "$addr" "NextHop" "$next_hop" "Proxy" "${proxy:-none}"
exit 0
