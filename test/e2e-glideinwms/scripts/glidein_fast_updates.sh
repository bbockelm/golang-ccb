#!/bin/bash
# GlideinWMS custom script, for this test only: the glidein's daemons update
# the collector every 30 seconds instead of every 270-370.
#
# Through OUTBOUND_CCB_ADDRESS, HTCondor before HTCONDOR-4150 drops a
# daemon's first update to its collector, and the next comes one
# UPDATE_INTERVAL later. Remove this script once GLIDEIN_CONDOR_VERSION has
# that fix.

glidein_config="$1"

add_config_line_source=$(grep -m1 '^ADD_CONFIG_LINE_SOURCE ' "$glidein_config" | cut -d ' ' -f 2-)
# shellcheck source=/dev/null
. "$add_config_line_source"

condor_vars_file=$(gconfig_get CONDOR_VARS_FILE "$glidein_config")
export condor_vars_file

for knob in UPDATE_INTERVAL MASTER_UPDATE_INTERVAL; do
	gconfig_add "E2E_$knob" 30
	add_condor_vars_line "E2E_$knob" C "-" "$knob" N N "-"
done

"$(gconfig_get ERROR_GEN_PATH "$glidein_config")" -ok "glidein_fast_updates.sh"
