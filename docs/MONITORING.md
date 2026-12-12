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
| `CCB_NAME` | `ccb@<full hostname>` | The ad's `Name`. Two brokers on one host need different names. |
| `CCB_ATTRS` | | Configuration macros to add to the ad, as for any daemon. |
| `STATISTICS_WINDOW_SECONDS` | 1200 | The span the `Recent*` values cover. |
| `STATISTICS_WINDOW_QUANTUM` | 240 | The step that span advances by. |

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
| `CCBRequestsFailed` | counter | Requests passed to their target, or for `CCB_PROXY_CONNECT` dialed, that did not complete. A request refused before that (unauthorized, malformed, over a rate limit) is not counted here. |
| `CCBStreamingRequests` | counter | Requests the broker proxies, including relay hops of an inbound tunnel. |
| `CCBStreamingSessions` | counter | Relays started: proxied requests and outbound proxy connections. |
| `CCBStreamingActive` | gauge | Relays running now. |
| `CCBStreamingFailed` | counter | Relays that ended on an error, or cut off with data still in flight, rather than closing cleanly. |
| `CCBStreamingBytes` | counter | Bytes relayed, both directions together. A relay between two TCP connections adds its bytes when it closes. |
| `CCBStreamingHandshakesActive` | gauge | Relays being set up: waiting for the target to connect back, or for the outbound target to answer. |
| `CCBOutboundRequests` | counter | Authorized `CCB_PROXY_CONNECT`s. |
| `CCBOutboundForwarded` | counter | `CCB_PROXY_CONNECT`s an inside broker passed to its next hop. |
| `CCBOutboundFailed` | counter | `CCB_PROXY_CONNECT`s whose target or next hop could not be reached, including targets `CCB_OUTBOUND_TARGET_ALLOWLIST` refuses. |
| `CCBTunnelRelays` | counter | Inbound tunnel connections this broker relayed to a daemon registered with it. |
| `CCBTunnelRelaysFailed` | counter | Inbound tunnel connections whose route named nothing registered here. |

### htc-ccb's own

| Attribute | Kind | Meaning |
|---|---|---|
| `CCBOutboundSessions` | counter | Relays of `CCB_PROXY_CONNECT`s. Also counted in `CCBStreamingSessions`. |
| `CCBOutboundActive` | gauge | Relays of `CCB_PROXY_CONNECT`s running now. |
| `CCBCarriersConnected` | gauge | Inside brokers attached over a carrier (`CCB_CARRIER_LISTEN`). |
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

### Inside broker

Published only by a broker with an upstream. No address in the ad carries
credentials: a URL loses its user information, query and fragment, and a
`cmd:` carrier is published as the program's name alone.

| Attribute | Meaning |
|---|---|
| `CCBOutboundNextHop` | `CCB_OUTBOUND_NEXT_HOP`. |
| `CCBUpstreamsConfigured` | Upstream brokers this broker registers with. |
| `CCBUpstreamsConnected` | Those it is registered with now. |
| `CCBUpstreamReconnects` | Registrations made after one was lost, all upstreams together (a counter). |
| `CCBUpstreams` | A list with an ad per upstream: `Address`; `State`, one of `Connecting` (never registered), `Connected` or `Disconnected`; `ConnectedSince`, the Unix time of the current registration; `Contact`, this broker's contact through it; and `Reconnects`. `ConnectedSince` and `Contact` are present only while connected. |

The registration state is read once a second, so a registration lost and
made again within a second is not seen.

```sh
condor_status -subsystem CCB -af Name CCBUpstreamsConnected 'CCBUpstreams[0].State'
```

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
