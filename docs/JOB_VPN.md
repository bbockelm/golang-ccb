# A network for jobs, through the tunnel

A job can have the Internet as seen from the outside broker, and nothing of the
network its machine is on. Its container (or, without Docker, its process) gets
one interface, a tunnel to the `htc-ccb` on the same host. That broker ends the
job's TCP connections and UDP flows itself and sends each down its carrier to
the outside broker, which makes the connection.

```
job -- condor0 -- htc-ccb on the host == one carrier == outside htc-ccb -- Internet
```

The tunnel is the only interface the job has. When the broker or the carrier is
down the job has no network, not another one.

This page takes the two brokers of [ADMIN_TUNNELING.md](ADMIN_TUNNELING.md) as
running.

## 1. The exit

The exit is the outside broker the execution points already use for HTCondor's
own connections ([ADMIN_TUNNELING.md §4.1](ADMIN_TUNNELING.md#41-the-outside-broker)).
Add to its configuration, which has `CCB_OUTBOUND_PROXY = true` already:

```
CCB_VPN_EXIT  = true
CCB_VPN_ALLOW = h-*@pool.example.org
```

`CCB_VPN_ALLOW` is the identities the brokers on the jobs' hosts authenticate as.

Jobs then reach every public address but the broker's own.

`CCB_OUTBOUND_TARGET_ALLOWLIST` is what daemons may reach and does not apply to
jobs; `CCB_VPN_TARGET_DENYLIST` and `CCB_VPN_BLOCKED_PORTS` do not apply to
daemons. A host that may send jobs' traffic may also ask for a daemon's
connection, so set `CCB_OUTBOUND_TARGET_ALLOWLIST` to the pool's own addresses.
Left unset, it lets these hosts reach every address the broker can but loopback
and link-local ones, private ones included, and the broker warns of it when it
starts.

These knobs are read when the broker starts, the two of who
may send also on a reconfig:

| Knob | Meaning |
|---|---|
| `CCB_VPN_EXIT` | carry jobs' traffic (`false`) |
| `CCB_VPN_ALLOW` | who may send it, written like `ALLOW_DAEMON`. Unset, the default, is nobody |
| `CCB_VPN_DENY` | who may not, whatever `CCB_VPN_ALLOW` says |
| `CCB_VPN_TARGET_ALLOWLIST` | where jobs may connect, as IPv4 and IPv6 addresses and CIDR blocks. Unset, the default, is every public address |
| `CCB_VPN_TARGET_DENYLIST` | where jobs may not connect, in the same form, whatever the allow-list says. Unset, the default, denies nothing more |
| `CCB_VPN_BLOCKED_PORTS` | ports jobs may not connect to, over TCP or UDP, at any address, those on the allow-list included (`25`). `none` blocks no port |

Put the addresses of the pool's own services on the deny-list: its central
manager, its access points, and any address this broker is reached at besides
`-public` and those of its host's interfaces, such as a load balancer's. Jobs'
connections to them come from this broker's address.

```
CCB_VPN_TARGET_DENYLIST = 192.0.2.0/24, 2001:db8:10::/48
```

What an allow-list does not name is refused once there is one, and besides that:

- Loopback, link-local, multicast, broadcast and cloud metadata addresses are
  always refused.
- Private, carrier-grade NAT, documentation and other special-purpose addresses
  are refused unless an entry lies inside such a range: `10.3.0.0/16` or
  `fd00:3::/32` allows it, `0.0.0.0/0` and `::/0` do not.
- The broker's own addresses, which are those of its host's interfaces and the
  one in `-public`, are refused unless an entry is exactly that address.
- `0.0.0.0/0` is all of IPv4 only, and `::/0` all of IPv6 only.
- An IPv6 address that stands for an IPv4 one (`::ffff:192.0.2.1`,
  `64:ff9b::192.0.2.1`) is judged as that IPv4 address. 6to4, Teredo and
  `64:ff9b:1::/48` addresses are always refused.

A list that is empty, or has an entry that does not parse, stops the broker from
starting. A name cannot be an entry: the exit sees addresses only.

A peer that sends jobs' traffic must also be authorized to use the broker as an
outbound proxy, at `DAEMON`, `ADVERTISE_STARTD`, `ADVERTISE_SCHEDD` or
`ADVERTISE_MASTER`. A broker between the jobs' host and the exit needs
`CCB_VPN_ALLOW` too, and the exit sees that broker's identity. An outside broker without `CCB_VPN_EXIT`, or too old to
have it, refuses that traffic, and jobs are told so when they start.

A tunnel whose broker is not authorized is limited to
`CCB_CARRIER_MAX_UNAUTHORIZED_STREAMS` connections and closed after
`CCB_CARRIER_PIPE_PROBATION`, so the two brokers must authenticate.

### What jobs may use of it

Jobs' connections are counted apart from the pool's own, and get at most half of
any broker-wide limit on relays or proxy requests. Within that:

| Knob | Meaning |
|---|---|
| `CCB_LIMIT_JOB_FLOW_TOTAL_RATE`, `_BURST` | connections jobs open per second, all jobs together (500, burst 2000) |
| `CCB_LIMIT_MAX_JOB_FLOWS_TOTAL` | connections jobs have open at once (4096, or half of `CCB_LIMIT_MAX_SPLICES_TOTAL` if that is less) |
| `CCB_LIMIT_JOB_IDENTITY_SHARE` | per cent of the two above for the jobs of one `CCB_VPN_ALLOW` identity (25) |
| `CCB_LIMIT_JOB_BANDWIDTH_TOTAL_RATE`, `_BURST` | bytes per second, both directions together (no limit) |

Jobs' bytes also count against `CCB_LIMIT_BANDWIDTH_TOTAL_RATE`. With that set
and no limit of their own, jobs can use all of it; with neither, all of the
broker's link. The same limits apply on the jobs' host, to the jobs there.
`CCB_LIMIT_ENABLE = false` turns them all off. See
[RATE_LIMITS.md](RATE_LIMITS.md#jobs-flows).

## 2. The broker on the jobs' host

```
CCB_OUTBOUND_NEXT_HOP = wss://ccb.example.org:443/ccb/tunnel
CCB_VPN_SOCKET        = /run/htc-ccb/vpn.sock
```

| Knob | Meaning |
|---|---|
| `CCB_VPN_SOCKET` | the unix socket `htc-ccb-vpn` hands interfaces to. An absolute path, in a directory made if it is missing. Unset, the default, turns all of this off |
| `CCB_VPN_USERS` | who may use it: names, uids, or `*` for every user. Checked against the caller's uid, as the kernel reports it. Unset, the default, is root and the broker's own user |
| `CCB_VPN_DNS` | the resolvers jobs' names are looked up at, through the exit and over TCP: IPv4 addresses, each with an optional port (`8.8.8.8, 1.1.1.1`, the default) |
| `CCB_VPN_MAX_SESSIONS` | jobs, or commands under `htc-ccb-vpn exec`, at once (256) |
| `CCB_VPN_MAX_SESSIONS_PER_USER` | the same for one uid (128) |
| `CCB_VPN_MAX_FLOWS` | connections of one job at once (256). One that has ended counts until the job has taken all that came over it, or for 5 minutes |
| `CCB_VPN_MAX_MEMORY` | MiB the connections of all jobs may hold in the broker (2048). Each counts as 768 KiB, and past half of the whole a job gets no more than an equal part. A connection past it is refused |
| `CCB_VPN_OWN_TUNNEL` | give jobs' traffic a second tunnel to the same outside broker (`false`) |

Jobs' traffic waits for that of the daemons on the host, so that it does not
slow them down, but within one tunnel a lost packet holds up everything behind
it, whoever sent it. On a path that loses packets set
`CCB_VPN_OWN_TUNNEL = true`. The outside broker then holds two tunnels for each
host with jobs. It applies to `ws`, `wss`, `http`, `https` and `tcp` tunnels;
jobs' traffic shares any other.

The broker needs no privileges for this. It needs the uids of its callers to
mean the same to it as to them, so do not give it a user namespace of its own.
When it runs in a container, share the socket's *directory* with it and with
whatever uses the socket: the socket is a new file each time the broker starts.

Where the exit's resolvers must be used, list them in `CCB_VPN_DNS`; at the
exit, a resolver on a private address needs an entry in
`CCB_VPN_TARGET_ALLOWLIST`.

Without `CCB_OUTBOUND_NEXT_HOP` the broker is its own exit, and needs §1's
knobs.

## 3. Docker containers

`htc-ccb-vpn plugin` is a Docker network driver named `htc-ccb-vpn`. Run one
per host:

```sh
docker run -d --name htc-ccb-vpn --restart always \
  --user 0 --network host \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add DAC_OVERRIDE \
  --device /dev/net/tun \
  -v /run/docker/plugins:/run/docker/plugins \
  -v /run/htc-ccb:/run/htc-ccb \
  --entrypoint /usr/local/bin/htc-ccb-vpn \
  ghcr.io/bbockelm/golang-ccb:latest plugin
```

The binary is static, so any other image will do too.

Then make a network, once, and start containers on it:

```sh
docker network create -d htc-ccb-vpn --subnet 10.77.0.0/24 --gateway 10.77.0.1 jobs
docker run --rm --network jobs --dns 10.77.0.1 alpine wget -qO- http://example.org/
```

`--dns` with the gateway's address is required. Without a DNS server of the
container's own Docker looks its names up from the host, so the driver refuses
to start it.

The subnet is seen only inside the containers; change it if it hides something
they need at the exit. The gateway is its first address. Containers on one
network cannot reach each other, and ports cannot be published.

What happens when something restarts:

| | |
|---|---|
| the broker | running containers get their network back when it returns; connections are lost. Until then a container starting on the network waits up to 30 seconds for it, and then does not start |
| the plugin | containers running at the time lose their network until they are restarted. Networks remain |
| Docker, with `live-restore` | nothing |
| Docker, without it | containers with a restart policy come back, once the plugin has |

| Flag | Environment | Default |
|---|---|---|
| `-socket` | `HTC_CCB_VPN_SOCKET` | `/run/htc-ccb/vpn.sock` |
| `-plugin-socket` | `HTC_CCB_VPN_PLUGIN_SOCKET` | `/run/docker/plugins/htc-ccb-vpn.sock` |

## 4. One command, without Docker

```sh
htc-ccb-vpn exec -- curl https://example.org/
```

runs a command in a network namespace of its own with the tunnel in it, as the
user who ran it and with no capabilities. It needs no privileges, but it does
need:

- `/dev/net/tun`, openable by the user;
- a kernel that lets users make user namespaces. Ubuntu 24.04 does not by
  default: set `kernel.apparmor_restrict_unprivileged_userns = 0`, or give the
  binary an AppArmor profile that allows `userns`;
- inside a Docker container, `--device /dev/net/tun` and seccomp and AppArmor
  profiles that allow `unshare` and `mount`. Docker's defaults do not;
- the user named in the broker's `CCB_VPN_USERS`.

When any of it is missing the command is not run and the status is 125. It is
126 if the command cannot be executed, 127 if there is none, 128 + N if signal
N killed it, and otherwise the command's own.

The session ends with the command. Processes it leaves behind have no network.
If the broker stops, the command loses its network for good.

`-label TEXT` (`HTC_CCB_VPN_LABEL`) is what the broker's log calls the session.
A command whose only argument is `-classad`, which is how HTCondor asks a file
transfer plugin to describe itself, is run with no network and without asking
the broker.

Files are not hidden from the command, only the network. The sockets of the
host's own resolvers (systemd-resolved, nscd, Avahi, D-Bus) are, as names would
be looked up through them from the host.

## 5. What is carried

TCP and UDP over IPv4. There is no IPv6 and no ICMP beyond the gateway, so
`ping` works only on the gateway. Incoming connections are not carried.

A connection the exit refuses or cannot make fails in the job as it would on an
ordinary network: refused, or unreachable.

One side of a connection may finish sending and the other go on for as long as
it likes. Once one has, the connection is reset when nothing has moved for an
hour, or for two minutes if nothing ever did. A reset by either end reaches the
other as a reset.

Names are answered at the gateway, whatever protocol they are asked over. Only
IPv4 addresses are given out; a question for an IPv6 address gets an empty
answer. A job has at most 64 questions answered at once; one past that over
UDP is dropped. The broker asks the resolvers at most 1024 questions at once
for all jobs, and past half of that a job gets no more than an equal part.
Answers of up to 4 KiB are kept, 4096 of them, for as long as their TTL says
and at most an hour; that a name does not exist, at most five minutes.

`http_proxy` and the like naming a proxy on the host's network do not work in a
job, as that network is not there.

## 6. Watching it

Each session is logged by the broker when it starts and ends, with the user and
label. Sessions refused are logged at most once a minute.

With `CCB_AUDIT_LOG` set, each connection of a job is an `app.ccb.request`
record in the audit journal of both brokers: on the jobs' host with the uid and
label of its session, at the exit with the identity of the broker that sent it,
and at both with its destination. The broker that dials the destination adds
the address it connected to or refused (`DestinationAddress`), and that
address's origin AS numbers (`DestinationASNs`) and their holders
(`DestinationOrg`) when it has a prefix-to-AS table and the AS organizations
file. It writes an `app.ccb.flow` record when the flow closes, with the bytes
each way, the duration and why it ended, under the same `FlowID`.
`CCB_AUDIT_JOB_FLOWS = false` leaves them all
out ([RATE_LIMITS.md](RATE_LIMITS.md#registrations-and-requests-in-the-audit-journal)). `CCBVPNSessions`, `CCBVPNFlows` and the rest are in the broker's ad
([MONITORING.md](MONITORING.md#htc-ccbs-own)).
