# Monitoring: the collector ad

htc-ccb sends the collector an ad with `MyType = "CCB"`, as other daemons
send theirs, every `CCB_UPDATE_INTERVAL` seconds (default `UPDATE_INTERVAL`,
300), and withdraws it when the daemon shuts down. It needs nothing but
`COLLECTOR_HOST`.

```sh
condor_status -subsystem CCB
condor_status -subsystem CCB -af Name CCBEndpointsConnected RecentCCBRequestsFailed
```

`condor_status -any` lists it with every other ad.

## When it advertises

| Knob | Default | Meaning |
|---|---|---|
| `CCB_ADVERTISE` | `true` on an outside broker, `false` on an inside broker | Send the ad. An inside broker is one with `CCB_OUTBOUND_NEXT_HOP` set, or started with `-carrier-stdio`. A reconfig applies it: turned off, the ad is withdrawn. |
| `CCB_UPDATE_INTERVAL` | `UPDATE_INTERVAL`, else 300 | Seconds between updates. |
| `CCB_NAME` | `ccb@<full hostname>` | The ad's `Name`. Two brokers on one host need different names. A reconfig that changes it withdraws the ad under the old name. |
| `CCB_ATTRS` | | Configuration macros to add to the ad, as for any daemon. |
| `STATISTICS_WINDOW_SECONDS` | 1200 | The span the `Recent*` values cover. |
| `STATISTICS_WINDOW_QUANTUM` | 240 | The step that span advances by. |

A reconfig applies `CCB_ADVERTISE`, `CCB_UPDATE_INTERVAL`, `CCB_NAME`,
`CCB_ATTRS` and `COLLECTOR_HOST`; a collector dropped from `COLLECTOR_HOST`
has the ad withdrawn. The `STATISTICS_WINDOW_*` knobs are read at startup.

## What it carries

The ad has the attributes every daemon ad has (`Name`, `Machine`,
`MyAddress`, `CondorVersion`, `DaemonStartTime`, `MonitorSelf*`, ...).
`MyAddress` is the broker's `-public` address.

A **counter** is published twice: `<Name>`, its total since the daemon
started, and `Recent<Name>`, its count over the last
`STATISTICS_WINDOW_SECONDS` (`RecentStatsLifetime` says how many seconds
that is, which is less just after a start). A **gauge** is published as
`<Name>`, its value now, and `<Name>Peak`, the highest it has been.

### Registrations and requests

These have the names and meaning of the statistics HTCondor's own CCB
publishes in the collector ad, so a query written for one reads the other.

| Attribute | Kind | Meaning |
|---|---|---|
| `CCBEndpointsConnected` | gauge | Daemons registered and connected now. |
| `CCBEndpointsRegistered` | gauge | Registrations the broker holds: the connected ones and those that may still reconnect under their ccbid. |
| `CCBReconnects` | counter | Registrations that reclaimed an earlier ccbid. |
| `CCBRequests` | counter | `CCB_REQUEST`s answered in standard mode, plus those naming a ccbid nothing is registered under. |
| `CCBRequestsNotFound` | counter | `CCB_REQUEST`s naming a ccbid nothing is registered under. |
| `CCBRequestsSucceeded` | counter | Requests completed: the target connected back to the requester, or the broker spliced the two. Counts every kind of request below. |
| `CCBRequestsFailed` | counter | Requests whose target was found, or for `CCB_PROXY_CONNECT` dialed, that did not complete, including those a limit refused after that (`CCB_LIMIT_TARGET_REQUEST_RATE`, the relay caps). A request refused before that (unauthorized, malformed, over a connection or command limit, or to an outbound target this broker does not permit) is not counted here. |
| `CCBStreamingRequests` | counter | Requests the broker proxies, including relay hops of an inbound tunnel. |
| `CCBStreamingSessions` | counter | Relays started: proxied requests and outbound proxy connections. |
| `CCBStreamingActive` | gauge | Relays running now. |
| `CCBStreamingFailed` | counter | Relays that ended on an error, or cut off with data still in flight, rather than closing cleanly. |
| `CCBStreamingBytes` | counter | Bytes relayed, both directions together. A running relay adds its bytes every 10 seconds. |
| `CCBStreamingHandshakesActive` | gauge | Relays being set up: waiting for the target to connect back, or for the outbound target to answer. |
| `CCBOutboundRequests` | counter | Authorized `CCB_PROXY_CONNECT`s. |
| `CCBOutboundForwarded` | counter | `CCB_PROXY_CONNECT`s an inside broker passed to its next hop. |
| `CCBOutboundFailed` | counter | `CCB_PROXY_CONNECT`s whose target or next hop could not be reached. A target this broker does not permit (`CCB_OUTBOUND_TARGET_ALLOWLIST`, loopback, link-local) counts in `CCBOutboundRequests` alone. |
| `CCBTunnelRelays` | counter | Inbound tunnel connections this broker relayed to a daemon registered with it. |
| `CCBTunnelRelaysFailed` | counter | Inbound tunnel connections whose route named nothing registered here. |

### htc-ccb's own

| Attribute | Kind | Meaning |
|---|---|---|
| `CCBOutboundSessions` | counter | Relays of `CCB_PROXY_CONNECT`s. Also counted in `CCBStreamingSessions`. |
| `CCBOutboundActive` | gauge | Relays of `CCB_PROXY_CONNECT`s running now. |
| `CCBCarriersConnected` | gauge | Inside brokers attached over a carrier (`CCB_CARRIER_LISTEN`). |
| `CCBWebTransportSessions` | gauge | Of those, the ones over WebTransport. Published while `CCB_CARRIER_WEBTRANSPORT` is served. |
| `CCBVPNSessions` | counter | Jobs given a network ([JOB_VPN.md](JOB_VPN.md)). Like the other `CCBVPN` attributes, published only by a broker with `CCB_VPN_SOCKET` or `CCB_VPN_EXIT`. |
| `CCBVPNSessionsRefused` | counter | Jobs refused one: not a permitted user, over a cap, or no exit that carries job traffic. |
| `CCBVPNSessionsActive` | gauge | Jobs with a network now. |
| `CCBVPNFlows` | counter | Connections and UDP flows of jobs, at the broker on their host and at the exit. At the exit they also count as `CCB_PROXY_CONNECT`s. |
| `CCBVPNFlowsFailed` | counter | Those whose destination was refused or could not be reached. |
| `CCBPendingBytes` | gauge | Bytes held for connections and carrier pipes not yet authorized, against `CCB_LIMIT_MAX_PENDING_BYTES_TOTAL` ([RATE_LIMITS.md](RATE_LIMITS.md#bytes-held-before-authorization)). |
| `CCBLimitRefusals` | counter | Connections and commands refused by a rate limit or cap ([RATE_LIMITS.md](RATE_LIMITS.md)). |
| `CCBLockoutMode` | | `CCB_LIMIT_BAN_MODE` in force: `off`, `observe` or `enforce`. |
| `CCBLockouts` | counter | Source lockouts started in enforce mode. |
| `CCBLockoutsActive` | | Source lockouts in force now. |
| `CCBLockoutRefusals` | counter | Connections refused because their source is locked out. |
| `CCBLockoutsObserved`, `CCBLockoutsActiveObserved`, `CCBLockoutRefusalsObserved` | | The same, in observe mode: the lockouts it would have started, would have in force now, and the connections they would have refused. |

The `Observed` attributes answer what enforce mode would do before it is
turned on: run with `CCB_LIMIT_BAN_MODE = observe`, then read
`RecentCCBLockoutsObserved` and `RecentCCBLockoutRefusalsObserved`. A
reconfig that changes the mode moves the lockouts in force between
`CCBLockoutsActive` and `CCBLockoutsActiveObserved`.

With `CCB_LIMIT_ASN_FILES` set or the prefix-to-AS files downloaded
([RATE_LIMITS.md](RATE_LIMITS.md#classes-by-asn)), the ad describes the
prefix-to-AS table in use. Only `CCBASNTableLoadFailures` is published
while there is no table.

| Attribute | Meaning |
|---|---|
| `CCBASNTablePrefixesV4`, `CCBASNTablePrefixesV6` | Distinct prefixes in the table. |
| `CCBASNTableSkippedLines` | Lines of the files that did not parse and were left out. |
| `CCBASNTableDataTime` | Unix time the oldest of the files was last modified. |
| `CCBASNTableLoadTime` | Unix time the table was loaded. |
| `CCBASNTableLoadFailures` | Loads of the files that failed since the broker started, at startup, reconfig or after a download: each kept the table in force, used the previous download, or ran without one. A reconfig refused for another reason is not counted. |

When the broker downloads the data itself
([RATE_LIMITS.md](RATE_LIMITS.md#downloading-the-data)), the ad describes
the downloads. Times are Unix times; an attribute is left out until there is
a value for it.

| Attribute | Meaning |
|---|---|
| `CCBASNDownloadLastAttempt`, `CCBASNOrgDownloadLastAttempt` | When the prefix-to-AS files, or the AS Organizations file, were last checked. |
| `CCBASNDownloadLastSuccess`, `CCBASNOrgDownloadLastSuccess` | When a check last succeeded, whether or not it found a new file. |
| `CCBASNDownloadFailures`, `CCBASNOrgDownloadFailures` | Checks that failed in a row since the last success. A check that finds the newest file still one the broker refused counts. |
| `CCBASNDownloadNextAttempt`, `CCBASNOrgDownloadNextAttempt` | When the next check is due. |
| `CCBASNDownloadFileV4`, `CCBASNDownloadFileV6` | The name of the prefix-to-AS file in use, as the server lists it, e.g. `routeviews-rv2-20261212-1200.pfx2as.gz`. |
| `CCBASNDownloadFileTimeV4`, `CCBASNDownloadFileTimeV6` | When the server says it made that file. |
| `CCBASNOrgDownloadFile`, `CCBASNOrgDownloadFileTime` | The AS Organizations file in use, and the server's modification time for it. |
| `CCBASNOrgTableASNs` | AS numbers the AS Organizations table names. |
| `CCBASNOrgTableDataTime`, `CCBASNOrgTableLoadTime` | The file's modification time, and when it was loaded. |
| `CCBASNOrgTableLoadFailures` | Loads of the AS Organizations file that failed since the broker started. |

Alert when downloads keep failing:

```sh
condor_status -subsystem CCB -const 'CCBASNDownloadFailures >= 5 || CCBASNOrgDownloadFailures >= 5'
```

The admission priorities ([RATE_LIMITS.md](RATE_LIMITS.md#automatic-admission-priorities)):

| Attribute | Kind | Meaning |
|---|---|---|
| `CCBKnownBlocks` | | Address blocks (IPv4 /24, IPv6 /48) known to authorize. |
| `CCBKnownASNs` | | Origin ASN keys with a known block; 0 without a prefix-to-AS table. |
| `CCBUnknownPending` | | TCP connections in their handshake from blocks not known, all classes together. Carrier pipes are `CCBUnknownCarrierPipes`. |
| `CCBUnknownPendingBytes` | | Bytes held before authorization for sources in blocks not known. |
| `CCBUnknownCarrierPipes` | | Carrier pipes not yet authorized from blocks not known. |
| `CCBUnknownHTTPSSessions` | | HTTPS carrier sessions from blocks not known. |
| `CCBUnknownShareRefusals` | counter | Refusals because the blocks not known held their share of a resource under pressure. Also counted in `CCBLimitRefusals`. |
| `CCBASNBudgetRefusals` | counter | Refusals at a per-ASN budget. Also counted in `CCBLimitRefusals`. |
| `CCBASNBudgetShrinks` | counter | Per-ASN budgets halved by a lockout. |
| `CCBASNBudgetsShrunk` | | Per-ASN budgets halved now. |
| `CCBHTTPSAllowanceRefusals` | counter | HTTPS carrier sessions refused over their source's allowance. Also counted in `CCBLimitRefusals`. |
| `CCBHTTPSAllowanceResets` | counter | HTTPS allowances started again because a session was closed before it was authorized. |
| `CCBHTTPSAllowancesRaised` | | Sources whose HTTPS allowance is above where it starts. |
| `CCBHTTPSAuthorizedBytes` | | What authorized HTTPS carrier sessions hold in their buffers, against `CCB_CARRIER_HTTPS_AUTHORIZED_BYTES`. Published once an HTTPS carrier is served. |
| `CCBHTTPSAuthorizedWindow` | | The window authorized HTTPS carrier sessions are given now, in bytes. |

### Inside broker

Published only by a broker with an upstream. No address in the ad carries
credentials: a URL is published as its scheme, host and port; a `cmd:`
carrier as the program's name alone; an address that does not parse
cleanly as its scheme alone.

| Attribute | Meaning |
|---|---|
| `CCBOutboundNextHop` | `CCB_OUTBOUND_NEXT_HOP`, each next hop, comma-separated. |
| `CCBUpstreamsConfigured` | Upstream brokers this broker registers with. |
| `CCBUpstreamsConnected` | Those it is registered with now. |
| `CCBUpstreamReconnects` | Registrations made after one was lost, all upstreams together (a counter). |
| `CCBUpstreams` | A list with an ad per upstream: `Address`; `State`, one of `Connecting` (never registered), `Connected` or `Disconnected`; `ConnectedSince`, the Unix time of the current registration; `Contact`, this broker's contact through it; and `Reconnects`. `ConnectedSince` and `Contact` are present only while connected. |
| `CCBWebTransportCarriers` | A list with an ad per `wts://` next hop: `Address`; `Transport`, what new connections use now, one of `webtransport`, `websocket` or `https`; `TransportSince`, when that began; `FallbackReason`, why it is not WebTransport, absent while it is; and `Fallbacks`, how often it fell back. |

The registration state is read once a second. A registration lost and made
again between two reads is a reconnect if it has a new contact, and is not
seen if it has the same one.

```sh
condor_status -subsystem CCB -af Name CCBUpstreamsConnected 'CCBUpstreams[0].State'
```

## `htc-ccb top`

Shows what a running broker is doing, and who with. Run it on the broker's
host as the broker's user, or root:

```sh
htc-ccb top
kubectl exec -it deploy/<name> -- /usr/local/bin/htc-ccb top
```

```
htc-ccb ccb.example.org:9618  up 1d2h  465 MiB  03:00:00 UTC
5700 daemons  12 relays  up 12 MiB/s  down 2.0 KiB/s
last minute: 40 registrations  3 drops  2400 requests (40.0/s)  7 refusals  |  1 locked out
upstream: outside.example.org:9618 connected 2h0m (3 reconnects)

ADDRESS       DAEMONS*  RELAYS    UP/S   DOWN/S  REG/M  DROP/M  REQ/M  REFUSED/M  LOCKED  WHY
192.0.2.1         5699      12  12 MiB  2.0 KiB     40       3   2400          0       -  drops: connection reset
198.51.100.7         1       0     0 B      0 B      0       0      0          7  12m30s  refusals: locked-out
```

The `upstream:` line, for an inside broker, is each upstream's state, as in
`CCBUpstreams`, how long the registration has been up, and its reconnects.

| Column | Meaning |
|---|---|
| `DAEMONS` | Registered and connected now. |
| `RELAYS` | Relays running now with an end here. |
| `UP/S`, `DOWN/S` | Bytes a second sent from here over relays, and sent to here, over the last 10 seconds. In the second line up is what the daemons sent. Standard-mode connections do not pass through the broker and are not in it. |
| `REG/M`, `DROP/M` | Registrations, and daemons' connections ended, in the last minute. |
| `REQ/M` | Requests made from here in the last minute. |
| `REFUSED/M` | Connections and commands refused in the last minute, by a limit or a lockout. |
| `LOCKED` | Time left of a lockout, or how many of a group's addresses are locked out. In parentheses, lockouts of observe mode, which refuse nothing. |
| `WHY` | The most common reasons for the drops and refusals, since the broker started or last forgot the address. |

| Option | Key | Meaning |
|---|---|---|
| `-by <group>` | `b` | What a row is: `address` (default), as the per-source limits count it, so a /64 for IPv6; `network`, a /24 or /48; `asn`, from the prefix-to-AS table; `class`, the rate-limit class. |
| `-sort <column>` | `s`, `r` | Column to sort by: `daemons` (default), `relays`, `registrations`, `drops`, `requests`, `refusals`, `up`, `down`, `locked` or `name`. |
| `-n <rows>` | | Most rows to show. |
| `-interval <time>` | | Time between refreshes, default `2s`. |
| `-once` | | Print one report and exit. The default when the output is not a terminal. |
| `-json` | | Print one report as JSON and exit. |
| `-ccbid <id>` | | Whether this ccbid is connected, from where and since when. Takes a number or a contact this broker gave out. |
| `-socket <path>`, `-local-name <name>` | | Which broker to ask, where there are several. |
| | `q` | Quit. |

It asks the broker over a Unix socket, `CCB_TOP_SOCKET` (default
`$(LOG)/htc-ccb.top`; `none` for no socket), which only the broker's user and
root can open. It can read and change nothing else. The path is read at
startup, and must be short enough for a socket: about 85 characters.

### The socket, for other programs

Other programs on the host may ask the socket too; its JSON is an interface,
and changes only by adding fields. Connect, send one JSON object, and read one
JSON object back; the broker then closes the connection. Unknown fields in
the query are ignored.

To learn whether an inside broker is registered with its upstreams now, without
reading its log (the ready file and `CCB_GET_TUNNEL_ADDRESS` keep the last
contact while a registration is down), send

```json
{"upstreams_only": true}
```

The broker answers without building an activity report, so it is cheap to
ask every few seconds:

```json
{"upstreams": [
  {"next_hop": "outside.example.org:9618", "state": "Connected",
   "contact": "outside.example.org:9618#17",
   "connected_since": "2026-12-27T15:04:05Z", "reconnects": 3}
]}
```

| Field | Meaning |
|---|---|
| `next_hop` | The upstream's address, as `CCBUpstreams` publishes it. |
| `state` | `Connecting` (never registered yet), `Connected` or `Disconnected` (registered before, not now). |
| `contact` | This broker's contact through the upstream, the last one assigned. It is kept while the registration is down: it does not say the state. Absent before the first registration. |
| `connected_since` | When the current registration came up, RFC 3339 in UTC. Absent unless `Connected`. |
| `reconnects` | Registrations after the first. |

There is an entry per upstream, in configured order. `upstreams` is absent
for a broker with no upstream, and from a broker too old to have the field.

Any other query is `htc-ccb top`'s: `by`, `sort`, `limit` and `ccbid`, as the
options above. Its answer is `{"report": {...}, "upstreams": [...]}`, the
report being what `htc-ccb top -json` prints (which also carries
`upstreams`). A query that fails is answered `{"error": "..."}`.

The broker remembers 16384 addresses, and an address with nothing open for an
hour. Past that, the ones it has no room for are counted together as
`(not tracked)`. `(no address)` is peers that have none, such as those over a
carrier. Counts start again when the broker does.

## Alerting

Some useful constraints:

```sh
# An inside broker that has lost its outside broker.
condor_status -subsystem CCB -const 'CCBUpstreamsConnected < CCBUpstreamsConfigured'
# Requests failing.
condor_status -subsystem CCB -const 'RecentCCBRequestsFailed > 0'
# Lockouts observe mode would have started.
condor_status -subsystem CCB -const 'RecentCCBLockoutsObserved > 0'
```
