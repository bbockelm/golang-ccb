#!/bin/bash
# The GlideinWMS frontend. Its "tunnel" group is the only thing in this test
# that knows about htc-ccb.
set -euo pipefail
. /opt/e2e/common.sh

home=/var/lib/gwms-frontend
wait_for /shared/pool/ready /shared/factory/running

# Credentials: to query the pool, to talk to the factory, and the pool's key
# to sign glidein IDTOKENs with.
mkdir -p "$home/.condor/tokens.d" "$home/passwords.d" "$home/cred.d"
cp /shared/pool/frontend.idtoken "$home/.condor/tokens.d/pool.idtoken"
cp /shared/factory/frontend.idtoken "$home/.condor/tokens.d/factory.idtoken"
cp /shared/pool/POOL "$home/passwords.d/POOL"

# The credential the factory forwards to the CE. The test CE authenticates
# the factory by its own IDTOKEN instead, so any unexpired JWT will do.
python3 - "$home/cred.d/ce.scitoken" <<'PY'
import sys, time, jwt
now = int(time.time())
tok = jwt.encode({"iss": "https://frontend.test/e2e", "sub": "e2e", "aud": "ANY",
                  "scope": "compute.create compute.read compute.modify compute.cancel",
                  "iat": now, "nbf": now, "exp": now + 86400}, "e2e", algorithm="HS256")
open(sys.argv[1], "w").write(tok + "\n")
PY

# What the frontend ships to each glidein of the tunnel group: htc-ccb, the
# CA of the outside broker's certificate, and the setup script.
mkdir -p "$home/htc-ccb/stage"
cp /opt/e2e/htc-ccb /shared/pool/ca.pem "$home/htc-ccb/stage/"
tar -C "$home/htc-ccb/stage" -czf "$home/htc-ccb/htc-ccb.tar.gz" htc-ccb ca.pem
cp /opt/e2e/htc_ccb_setup.sh "$home/htc-ccb/htc_ccb_setup.sh"
cp /opt/e2e/glidein_fast_updates.sh "$home/glidein_fast_updates.sh"

chown -R frontend:frontend "$home"
chmod 700 "$home/.condor/tokens.d" "$home/passwords.d"
chmod 600 "$home"/.condor/tokens.d/* "$home"/passwords.d/* "$home/cred.d/ce.scitoken"

# The glideins' IDTOKENs are issued as this host's TRUST_DOMAIN, so it is the
# pool's.
cat > /etc/condor/config.d/95-e2e.conf <<'CFG'
TRUST_DOMAIN = pool.test
SEC_CLIENT_AUTHENTICATION_METHODS = FS, IDTOKENS
CFG

httpd -k start
log "starting the frontend"
gwms-frontend upgrade
gwms-frontend start
follow_logs /var/log/gwms-frontend/frontend/frontend.err.log \
	/var/log/gwms-frontend/group_tunnel/tunnel.err.log
