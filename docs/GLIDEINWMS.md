# GlideinWMS glideins behind a site HTTP proxy

Some HPC sites block all outbound traffic from worker nodes except through an
HTTP proxy. A glidein on such a node can still join the pool: it runs `htc-ccb`
as its own connection broker, and that broker carries the glidein's traffic to
the pool over one WebSocket (`wss://`) connection made through the site's
proxy. [ADMIN_TUNNELING.md](ADMIN_TUNNELING.md) describes the mechanism; this
page covers the GlideinWMS setup.

Two things change:

- [Part A](#part-a-the-frontend-group): a frontend group whose glideins start
  `htc-ccb`.
- [Part B](#part-b-the-ccb-host): an `htc-ccb` on the pool's CCB host that
  accepts the tunnels.

The factory, the factory entries and the site's CE are unchanged.

```mermaid
flowchart LR
    subgraph site [HPC site]
        subgraph glidein [glidein on a worker node]
            STARTD[condor_startd] --> INSIDE[htc-ccb<br/>127.0.0.1]
        end
        INSIDE -->|"CONNECT ccb.example.org:443"| SQUID[site proxy]
    end
    SQUID -->|wss| OUTSIDE["htc-ccb on the CCB host<br/>:443 wss · :9618 shared port"]
    OUTSIDE --> COLLECTOR[collector]
    SCHEDD[schedd] -->|"CCB contact<br/>(CCB host)#…#…"| OUTSIDE
```

## Requirements

| Component | Version |
|---|---|
| GlideinWMS frontend | 3.11 or later (the `IdTokenGenerator` credential) |
| HTCondor in the glidein | 25.14 / 26.0 or later (`OUTBOUND_CCB_ADDRESS`) |
| HTCondor on the access points | 26.3.0 or later; or 26.0.1 or later with the schedd behind a CCB (HTCONDOR-4102) |
| `htc-ccb` | 0.8.0 or later on the CCB host; the same release in the glidein |

The schedd reaches a tunneled startd through a nested CCB contact: the CCB
host's address, then `#<id>#<id>`. Before 26.3.0, a schedd with a public
address does not follow the nested contact and the claim fails. The same applies
to tools run on the access point that contact a glidein directly, such as
`condor_ssh_to_job`.

From 26.0.1, a schedd that is itself behind a CCB does follow it, if the CCB
host's broker has a port of its own ([Part B, step 3](#3-configuration)). To
use such an access point, register the schedd and its shadows with that broker:

```
SCHEDD.USE_SHARED_PORT = False
SHADOW.USE_SHARED_PORT = False
SCHEDD.CCB_ADDRESS = ccb.example.org:9619
SHADOW.CCB_ADDRESS = ccb.example.org:9619
PRIVATE_NETWORK_NAME = <a name for the access point's network>
```

Under the shared port, `condor_shared_port` registers with the CCB in place of
the schedd, and the schedd does not follow the contact. Each running shadow
holds a connection to the CCB.

The glidein's HTCondor version comes from the factory's tarball. If the factory
offers more than one, select it with the `CONDOR_VERSION` attribute in the
frontend group.

The site's proxy must allow `CONNECT` to the CCB host on port 443. A stock
`squid.conf` denies `CONNECT` to any other port.

The `htc-ccb` on the CCB host must have the same `TRUST_DOMAIN` and pool
signing key as the pool's collector. The glidein presents one IDTOKEN to both.

## Part A: the frontend group

### 1. Stage the files

The group ships two files to the glidein:

| File | Contents |
|---|---|
| `htc-ccb.tar.gz` | the `htc-ccb` binary for the worker nodes' architecture, and optionally `ca.pem` |
| `htc_ccb_setup.sh` | [`contrib/glideinwms/htc_ccb_setup.sh`](../contrib/glideinwms/htc_ccb_setup.sh) from this repository |

`ca.pem` is the CA that signed the CCB host's certificate. It is needed only
when the worker nodes' system trust store does not contain that CA.

On the frontend host:

```sh
VERSION=...    # the release you want; the releases page lists them
mkdir -p /var/lib/gwms-frontend/htc-ccb/build
cd /var/lib/gwms-frontend/htc-ccb/build
curl -LO "https://github.com/bbockelm/golang-ccb/releases/download/v${VERSION}/htc-ccb_v${VERSION}_linux_amd64.tar.gz"
tar xzf htc-ccb_v${VERSION}_linux_amd64.tar.gz
cp htc-ccb_v${VERSION}_linux_amd64/htc-ccb .
# cp /path/to/ca.pem .     # only for a private CA
tar czf ../htc-ccb.tar.gz htc-ccb $( [ -f ca.pem ] && echo ca.pem )
curl -L -o ../htc_ccb_setup.sh \
  "https://raw.githubusercontent.com/bbockelm/golang-ccb/v${VERSION}/contrib/glideinwms/htc_ccb_setup.sh"
chown -R frontend: /var/lib/gwms-frontend/htc-ccb
```

The binary is static and runs on any Linux worker node of the matching
architecture.

### 2. The glidein's token

The glidein's broker registers with the CCB host and relays the glidein's
outbound connections through it, using the glidein's IDTOKEN. The default scope
(`READ ADVERTISE_STARTD ADVERTISE_MASTER`) is enough. The group generates the
token, signed with the pool's key:

```xml
<security>
   <credentials>
      <credential absfname="IdTokenGenerator" type="generator" purpose="callback" trust_domain="grid"
                  context="{'type': 'idtoken',
                            'password': '/var/lib/gwms-frontend/passwords.d/POOL'}"/>
   </credentials>
</security>
```

- `password` is the pool signing key, as the frontend already holds it for
  glidein tokens.
- `trust_domain` must match the factory entries' `trust_domain`.
- The token's issuer is the frontend host's `TRUST_DOMAIN`, which must equal
  the pool's. GlideinWMS 3.11.5 and later also accept `'issuer': '<pool trust
  domain>'` in the context.
- The frontend reuses a generated token until it expires (24 hours by default).
  After changing the key or issuer, remove the cached tokens:
  `rm /var/lib/gwms-frontend/cache/IdTokenGenerator_*`.
- The token's identity is `<GLIDEIN_Site>@<frontend host>`. Part B authorizes
  it.

### 3. Group attributes

| Attribute | Required | Value |
|---|---|---|
| `HTC_CCB_NEXT_HOP` | yes | the CCB host's carrier endpoint, `wss://ccb.example.org/ccb/tunnel` |
| `HTC_CCB_PROXY` | no | the site's proxy. Default: `https_proxy`, then `http_proxy`, from the glidein's environment |
| `HTC_CCB_PORT` | no | the broker's loopback port. Default: a free port |
| `HTC_CCB_KEEPALIVE` | no | `CCB_CARRIER_KEEPALIVE`, in seconds |

Set the attributes with `parameter="True"`:

```xml
<attrs>
   <attr name="HTC_CCB_NEXT_HOP" glidein_publish="False" job_publish="False" parameter="True" type="string"
         value="wss://ccb.example.org/ccb/tunnel"/>
</attrs>
```

### 4. Group files

```xml
<files>
   <file absfname="/var/lib/gwms-frontend/htc-ccb/htc-ccb.tar.gz" after_entry="True" const="True"
         executable="False" untar="True">
      <untar_options absdir_outattr="HTC_CCB_DIR" cond_attr="TRUE" dir="htc-ccb"/>
   </file>
   <file absfname="/var/lib/gwms-frontend/htc-ccb/htc_ccb_setup.sh" after_entry="True" const="True"
         executable="True"/>
</files>
```

The tarball entry must come first.

### 5. The collector address

HTCondor resolves the collector's host name on the worker node before it sends
an update. If the worker nodes cannot resolve the pool's names, give the
collector by address in the frontend configuration:

```xml
<collectors>
   <collector DN="/CN=cm.pool.example.org" node="192.0.2.10:9618" group="default" secondary="False"/>
</collectors>
```

### 6. Reconfigure

```sh
systemctl reload gwms-frontend
```

### What the setup script configures

`htc_ccb_setup.sh` writes these into the glidein's HTCondor configuration:

| Setting | Value |
|---|---|
| `DAEMON_LIST` | `CCB` added after `MASTER` |
| `CCB`, `CCB_ARGS` | the unpacked binary; `-listen 127.0.0.1:<port> -public 127.0.0.1:<port>` |
| `CCB_OUTBOUND_NEXT_HOP` | `HTC_CCB_NEXT_HOP` |
| `CCB_OUTBOUND_PROXY` | `True` |
| `CCB_CARRIER_PROXY` | the proxy, if one is set |
| `CCB_CARRIER_CA_FILE` | `ca.pem`, if the tarball has it |
| `CCB.SEC_DEFAULT_AUTHENTICATION_METHODS` | `FS` |
| `CCB.ALLOW_DAEMON`, `CCB.ALLOW_READ` | the glidein's own user |
| `STARTD.ALLOW_CLIENT` | GlideinWMS's list, plus `unauthenticated@unmapped/127.0.0.1` (the broker) |
| `CCB_ADDRESS` | `127.0.0.1:<port>` |
| `OUTBOUND_CCB_ADDRESS` | `<127.0.0.1:<port>>` |
| `CCB_TUNNEL_READY_FILE` | `$(LOG)/ccb_tunnel_ready` |

The glidein's daemons authenticate to its broker with `FS`. The broker
authenticates to the CCB host with the glidein's IDTOKEN.

A configuration error fails the glidein in validation, with the reason in the
glidein's `stderr` and in the factory's glidein logs.

## Part B: the CCB host

The tunnel ends at an `htc-ccb` on a host that the site's proxy can reach on
port 443 and that the pool's access points can reach on its shared port. This
can be the pool's central manager. Existing glideins
continue to use the existing CCB.

### 1. Install

```sh
VERSION=...    # the release you want; the releases page lists them
curl -LO "https://github.com/bbockelm/golang-ccb/releases/download/v${VERSION}/htc-ccb-${VERSION}-1.x86_64.rpm"
dnf install ./htc-ccb-${VERSION}-1.x86_64.rpm
```

The package installs `/usr/sbin/htc-ccb` and
`/etc/condor/config.d/50-htc-ccb.conf`, with every setting commented out.

### 2. Certificate

The broker needs a TLS certificate and key for its host name (for example
`ccb.example.org`), readable by the `condor` user. If the issuing CA is not in
the worker nodes' trust store, put it in the frontend's tarball as `ca.pem`
([Part A, step 1](#1-stage-the-files)).

```sh
install -d -o root -g condor -m 0750 /etc/condor/ccb
install -o root -g condor -m 0644 ccb.example.org.crt /etc/condor/ccb/tls.crt
install -o root -g condor -m 0640 ccb.example.org.key /etc/condor/ccb/tls.key
```

### 3. Configuration

In `/etc/condor/config.d/50-htc-ccb.conf`:

```condor
CCB = /usr/sbin/htc-ccb
DAEMON_LIST    = $(DAEMON_LIST), CCB
DC_DAEMON_LIST = $(DC_DAEMON_LIST) +CCB
CCB_LOG = $(LOG)/CcbLog

# Tunnels from the glideins.
CCB_CARRIER_LISTEN   = wss://0.0.0.0:443/ccb/tunnel
CCB_CARRIER_TLS_CERT = /etc/condor/ccb/tls.crt
CCB_CARRIER_TLS_KEY  = /etc/condor/ccb/tls.key

# Where the glideins' connections may go: the pool, by address and by name.
# Unset, any address except loopback and link-local.
CCB_OUTBOUND_PROXY = True
CCB_OUTBOUND_TARGET_ALLOWLIST = 192.0.2.0/24, *.pool.example.org

# The glideins' token identity, <GLIDEIN_Site>@<frontend host>.
CCB.ALLOW_ADVERTISE_STARTD = $(ALLOW_ADVERTISE_STARTD), *@frontend.example.org

CCB_SESSION_CACHE_FILE = $(SPOOL)/htc-ccb-sessions.db
VALID_SPOOL_FILES      = $(VALID_SPOOL_FILES) htc-ccb-sessions.db*
```

The broker takes an endpoint on the host's shared port, and the access points
reach it there. Give it a port of its own if the host has
`USE_SHARED_PORT = False`, or if an access point older than 26.3.0 uses it
([Requirements](#requirements)): those schedds cannot follow a nested contact
through a shared-port address.

```condor
CCB_ARGS = -listen 0.0.0.0:9619 -public ccb.example.org:9619
```

`CCB_OUTBOUND_TARGET_ALLOWLIST` matches targets as the glideins' daemons write
them, without name resolution. List both the pool's network (CIDR) and its host
names.

The broker verifies the glideins' IDTOKENs with the pool signing key and the
host's `TRUST_DOMAIN`, as the collector does.

The pool's daemons must also accept the glideins' updates and connections. A
pool that already runs glideins from this frontend needs no change. Otherwise,
the collector needs `ALLOW_ADVERTISE_STARTD` and `ALLOW_ADVERTISE_MASTER` for
the same identity.

### 4. Firewall

| Port | From |
|---|---|
| 443/tcp | the sites' proxies |
| 9618/tcp, the shared port (open already on a central manager); or the `CCB_ARGS` port | the pool's access points |

### 5. Start

```sh
condor_reconfig
```

The master starts the new daemon. It binds port 443 as root, then runs as the
`condor` user. Its log is `/var/log/condor/CcbLog`.

## Checking that it works

A glidein's startd appears in the pool with a nested CCB contact through the
CCB host:

```sh
condor_status -startd -constraint 'GLIDEIN_Site == "SITE"' -af Name CCBID
```

```
slot1@glidein_12345@wn042.site.example   192.0.2.20:9618?addrs=192.0.2.20-9618&alias=ccb.example.org&noUDP&sock=ccb#1#3#2
```

The glidein's broker writes a carrier report to its `CcbLog` at startup. Run
the same check by hand on a worker node, with the glidein's settings:

```sh
_condor_CCB_OUTBOUND_NEXT_HOP=wss://ccb.example.org/ccb/tunnel \
_condor_CCB_CARRIER_PROXY=http://squid.site.example:3128 \
BEARER_TOKEN_FILE=/path/to/glidein.idtoken \
  ./htc-ccb -listen 127.0.0.1:0 -carrier-check
```

[ADMIN_TUNNELING.md §6](ADMIN_TUNNELING.md#6-checking-that-it-works) explains
each stage of the report.

## Troubleshooting

| Symptom | Cause |
|---|---|
| glidein fails validation: `htc-ccb not found` | the tarball `<file>` entry is missing `untar="True"` or `absdir_outattr="HTC_CCB_DIR"` |
| `CcbLog`: `proxy-connect` fails with 403 | the proxy does not allow `CONNECT` to the CCB host, or the carrier is not on port 443 |
| `CcbLog`: `tls` fails with `unknown authority` | the worker nodes do not trust the CCB host's CA: add `ca.pem` to the tarball |
| `CcbLog`: `websocket-upgrade` fails with 401 | the CCB host does not accept the token: check the pool signing key |
| `CcbLog`: `far-broker-cedar` fails, `check that the client's tokens have iss matching server TrustDomain` | the token's issuer is not the pool's `TRUST_DOMAIN`: set the frontend host's `TRUST_DOMAIN` |
| CCB host `CcbLog`: `register denied` … `authorization denied for command` | `CCB.ALLOW_ADVERTISE_STARTD` on the CCB host does not admit the glidein's identity |
| CCB host `CcbLog`: `proxy-connect denied` | the CCB host's `htc-ccb` is 0.7.0 or earlier, which authorizes relaying only at `DAEMON` |
| glidein `StartdLog`: `Can't resolve collector` | the worker node cannot resolve the collector's name: give it by address ([Part A, step 5](#5-the-collector-address)) |
| glidein `CcbLog`: `target host "…" not permitted` | the CCB host's `CCB_OUTBOUND_TARGET_ALLOWLIST` lacks that address or name |
| glidein `StartdLog`: `DENIED authorization of server 'unauthenticated@unmapped/127.0.0.1' (I am acting as the client)` | `STARTD.ALLOW_CLIENT` does not admit the glidein's broker: use the current `htc_ccb_setup.sh` |
| glidein `StartdLog`: `CCBClient: failed to start connect to outbound CCB` | `OUTBOUND_CCB_ADDRESS` is not in angle brackets |
| schedd log: `refused streaming request` … `request missing ClaimId or MyAddress` | the CCB host's `htc-ccb` is 0.7.0 or earlier |
| startd in the pool, jobs never start, schedd log shows a failed connection to the startd | the schedd is older than 26.3.0 and not behind a CCB; see [Requirements](#requirements) |
| schedd log: `Invalid address: ccb.example.org:9619#<id>#<id>` | the schedd is older than 26.3.0 and under the shared port: set `SCHEDD.USE_SHARED_PORT = False` and `SHADOW.USE_SHARED_PORT = False` ([Requirements](#requirements)) |
| schedd log: `Failed to send CCB_REQUEST` to an address ending in `sock=…#<id>#<id>` | the schedd is older than 26.3.0 and the CCB host's broker is behind the shared port: give it a port of its own ([Part B, step 3](#3-configuration)) |

## Test

[`test/e2e-glideinwms`](../test/e2e-glideinwms) runs a stock GlideinWMS factory
and frontend, a Condor-C site with a worker node whose only route out
is a squid proxy, and a pool whose CCB host runs `htc-ccb` as in Part B. It
submits a job and checks that it runs on a glidein through the tunnel.
