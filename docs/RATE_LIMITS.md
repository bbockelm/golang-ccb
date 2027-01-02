# Rate limits

htc-ccb limits how often each network may use the broker, how much it may
hold at once, and how much bandwidth relayed connections may use. Limits are
on by default with per-host values that a well-behaved host does not reach;
everything that depends on the size and shape of your pool is off until you
set it.

## What is limited

Every limit applies at one point in a connection's life. The earlier it
applies, the less a refused client costs the broker.

| Stage | What | Refused how |
|---|---|---|
| Accept, before anything is read | **Connections** per source; connections still in their security handshake (**pending**) per source and per class; **bytes held** for pending connections and carrier pipes not yet authorized | Closed unread. No handshake is spent on it. |
| After the handshake, per command | **CCB_REGISTER**, **CCB_REQUEST** and **CCB_PROXY_CONNECT** rates | Queued up to `CCB_LIMIT_MAX_WAIT`; past that a request gets a failure reply that says which limit refused it, and a registration is closed. |
| While held | **Registrations** and **relayed connections** (streaming mode and outbound proxy) at once | As above. Checked before the target is asked to connect, so a refused relay costs the target nothing. |
| Per registered daemon | **Requests forwarded to it**, and requests it has not yet answered | Failure reply to the requester. This protects the daemon, not the broker. |
| Per registered daemon | **Control messages** it sends (heartbeats, results) | Never refused. The broker reads from it more slowly and TCP pushes back. |
| While relaying | **Bandwidth**, both directions together | Paced, never cut. |

Refusals are logged once as they start (`rate limit refusing`), then
summarised every minute with a count and the busiest sources
(`rate limit refusals`). A flood fills neither the log nor the disk.

When what peers share before they are authorized runs short, the broker
also favours the address blocks it has seen authorize, and bounds what each
origin AS may hold: see [Automatic admission
priorities](#automatic-admission-priorities).

## Sources, classes and scopes

A **source** is a peer address. An IPv6 source is its /64 by default, since
one host or site usually holds a whole /64 and could otherwise get a new
bucket with every address. `CCB_LIMIT_SOURCE_PREFIX_V4` and `_V6` change the
masks, for example to treat a whole NAT pool as one source.

A **network class** is a named set of networks with its own limits, listed as
CIDR networks, as autonomous system numbers ([Classes by
ASN](#classes-by-asn)), or both. A source belongs to the class with the most
specific network containing it; a source in no class's networks belongs to
the class listing its ASN. A source in no class is in the default class,
`DEFAULT`.

Most rates and caps exist in three scopes:

- **per source**: every source gets its own allowance;
- **per class** (`..._CLASS_...`): one allowance shared by every source in
  the class, which bounds a network however many addresses it spreads over;
- **broker-wide** (`..._TOTAL_...`): one allowance for everyone.

An operation must fit in every scope that applies to it.

A rate is a token bucket. `_RATE` is the sustained rate per second, and
`_BURST` is how many may go at once after a quiet spell. Setting a `_RATE`
without its `_BURST` gives a burst of one second's worth, not the burst it
replaced. 0 means no limit, for rates and caps alike.

## Defaults

| Limit | Default | Why |
|---|---|---|
| Connections per source | 50/s, burst 500 | An access point asking for dozens of execute points a second stays under it. A client stuck reconnecting in a loop does not. |
| Pending handshakes per source | 256 | Without it one source can take all 4096 of the broker's pending slots and lock everyone else out. |
| Pending handshakes per class | 3072 | Three quarters of the broker's 4096. The rest is left to classes you configure. Carrier pipes do not count. |
| Carrier pipes not yet authorized per source | 1024 | A site of 10,000 inside brokers behind one address reconnects in about 20 s at 2 s to authorize each. See [Carrier pipes](#carrier-pipes). |
| Carrier pipes closed before authorization per source | 50/s, burst 2000 | A fifth of such a site failing at once fits in the burst; a source opening and dropping pipes in a loop does not. |
| Bytes held before authorization | 128 MiB per source, 384 MiB per class, 512 MiB broker-wide | See [Bytes held before authorization](#bytes-held-before-authorization). |
| Registrations per source | 5/s, burst 100 | A host registers a handful of daemons. A NAT with a thousand behind it gets through a broker restart in a few minutes rather than all at once. |
| Requests per source | 50/s, burst 500 | Same reasoning as connections; every request is one. |
| Outbound proxy requests per source | 20/s, burst 200 | |
| Requests forwarded to one daemon | 20/s, burst 200 | Higher than any startd's legitimate rate of incoming connections. |
| Unanswered requests to one daemon | 100 | |
| Control messages from one daemon | 50/s, burst 500 | Heartbeats come every 20 minutes and results one per request, so only a broken daemon reaches it. |
| Relayed connections, broker-wide | descriptor limit ÷ 4 | A relay holds two descriptors. This leaves half the descriptors for registrations and new connections, so a relay flood cannot stop the broker accepting. |
| Jobs' flows, all together | 500/s, burst 2000; 4096 at once | Opening one costs about a millisecond of CPU, and one that is backed up holds 256 KiB, besides up to 32 MiB more for all of one tunnel. See [Jobs' flows](#jobs-flows). |
| Queue wait | 5 s | Smooths a burst into the configured rate instead of refusing most of it. |
| HTTPS carrier sessions per source | For a block not known, 4 at first and at most 64; for a known one, a fair share once the HTTPS limit is three quarters full | An HTTPS session costs more than a WebSocket one, and is the fallback for the few nodes that cannot upgrade. See [HTTPS carrier sessions per source](#https-carrier-sessions-per-source). |
| Share of blocks not known, past three quarters of a shared limit | 15% | Leaves the pool's own blocks most of a limit a flood fills. See [Automatic admission priorities](#automatic-admission-priorities). |
| Per-ASN budget | 25% of the class's pending and byte caps | Bounds how much of a class's allowance one network takes, however many addresses it uses. See [Per-ASN budgets](#per-asn-budgets). |
| Everything else | unlimited | Class-wide and broker-wide rates, registration and relay caps, and bandwidth all depend on your pool. Thousands of daemons behind one NAT, or a private schedd whose every shadow is relayed, are both legitimate. |

Loopback sources are exempt, as the local `condor_master` and tools are; set
`CCB_LIMIT_LOOPBACK = true` to limit them too. Connections that arrive over a
carrier (`CCB_CARRIER_LISTEN`) count against their class and the broker-wide
limits but not a per-source one, because one carrier fronts a whole cluster.
The carrier itself is admitted per source when it is opened on a WebSocket or
HTTPS carrier listener: see [Carrier pipes](#carrier-pipes).
Connections an inside broker receives through its own upstream registration
are exempt: the outside broker already limited whoever made them. On the
outside broker, the per-daemon (`TARGET_*`) limits do not apply to requests
routed through an inside broker; the inside broker applies them to the daemon
it relays to.

An inside broker that registers with the outside one over plain TCP rather
than a carrier is an ordinary source there, and it reverse-connects to the
outside broker once for every connection into its cluster. Put its address in
a class with connection, pending and relay limits sized for the whole cluster.

`htc-ccb` logs the policy in force at startup and after every reconfig, one
line per class. A reconfig whose limits do not parse keeps the previous
policy and logs why.

## Jobs' flows

A broker that carries jobs' traffic ([JOB_VPN.md](JOB_VPN.md)) counts each TCP
connection or UDP flow of a job as an outbound proxy request and a relayed
connection, apart from those of daemons:

- A source's or a class's limits apply to jobs' flows and to everything else
  separately. A class whose jobs have used up its relays can still relay for its
  daemons.
- Of the broker-wide limits on proxy requests and relays, jobs get what
  `CCB_LIMIT_JOB_FLOW_TOTAL_RATE` and `CCB_LIMIT_MAX_JOB_FLOWS_TOTAL` say and
  never more than half, even with those set to 0.
- Of what jobs get, the flows sent by one authenticated identity get at most
  `CCB_LIMIT_JOB_IDENTITY_SHARE` per cent (25): by default 125 a second and 1024
  at once. The lookups of jobs' names count with them, and so does asking the
  exit what it does. Set it to 100 where all the execution points authenticate as
  one identity.
- Jobs' bytes count against `CCB_LIMIT_BANDWIDTH_TOTAL_RATE` like any others,
  and against `CCB_LIMIT_JOB_BANDWIDTH_TOTAL_RATE` exactly as it is set. With a
  broker-wide limit and none for jobs, jobs can use all of it.

A refusal by these is reported as the `jobs'` limit, or the `per-identity` one.
In the job the connection is refused.

## Carrier pipes

On an outside broker with a `wss://` or `https://` `CCB_CARRIER_LISTEN`, each
pipe an inside broker opens -- a WebSocket upgrade, a WebTransport session, or
the first request of an HTTPS carrier session -- is admitted like a connection, by the address the
HTTP request came from. `X-Forwarded-For` and similar headers are not read.
Requests within an established HTTPS carrier session are not admitted again.

Over WebTransport, a source that is locked out is refused before the TLS
handshake. A connection that has no session yet counts against a limit of its
own, 127 at once and half of that for one address, and is closed after ten
seconds. Both are refused as QUIC's `CONNECTION_REFUSED`, without a time. A
pipe whose broker is not yet authorized holds 8 KiB for each stream it may open
(`CCB_CARRIER_WEBTRANSPORT_MAX_STREAMS`), 4 MiB by default, against the byte
limits below, and is closed if its address changes.

| Check | Refused how |
|---|---|
| The source is locked out | 503, `Retry-After`: the time left on the lockout |
| Connections per class and broker-wide (`CCB_LIMIT_CONNECT_CLASS_RATE`, `CCB_LIMIT_CONNECT_TOTAL_RATE`), if set | 503, `Retry-After`: a time spread at the rate (below) |
| Pending pipes per source (`CCB_LIMIT_MAX_PENDING_PIPES`, default 1024) | 503, `Retry-After` from the source's schedule (below) |
| Pipes closed before authorization per source (`CCB_LIMIT_PIPE_CHURN_RATE`, `_BURST`, default 50/s, burst 2000) | 503, `Retry-After`: a time spread at the rate (below) |
| Bytes held per source (`CCB_LIMIT_MAX_PENDING_BYTES`) | 503, `Retry-After` from the source's schedule |
| Bytes held per class and broker-wide (`CCB_LIMIT_MAX_PENDING_BYTES_CLASS`, `_TOTAL`), for a source over its fair share | 503, `Retry-After` from the schedule for pipes not yet authorized |
| Pipes not yet authorized per source (`CCB_CARRIER_MAX_UNAUTHORIZED_PER_SOURCE`, off by default) | 503, `Retry-After` from the source's schedule |
| Past three quarters of a shared limit, the share of blocks not known (`CCB_LIMIT_UNKNOWN_SHARE`); a per-ASN budget (`CCB_LIMIT_ASN_SHARE`) | 503, `Retry-After` from the schedule for pipes not yet authorized; for the HTTPS session limit, from that limit's schedule |
| HTTPS carrier sessions per source (`CCB_LIMIT_HTTPS_SESSIONS`, with a slow start for blocks not known) | 503, `Retry-After` from the source's schedule |

A refusal because a limit on what is held at once is full is given a time on
that limit's schedule: the first refusal is told one second, and each later
one a little more, at the rate the limit can admit pipes, so that inside
brokers reconnecting at once are told to come back spread out, at most ten
seconds away. For the limit on pipes not yet authorized, and a source's own
caps, that rate is the limit's size over how long a place in it has lately
been held; for the session limit, whose sessions may last days, it is how
often sessions have lately ended. The carrier's session limit, its HTTPS
session limit and its limit on pipes not yet authorized each have their own
schedule, and a source's fair share of the class and broker-wide byte caps
shares the last of these; a source's own caps (pending pipes, bytes held,
pipes not yet authorized, and `CCB_CARRIER_MAX_PER_SOURCE`) have one per
source, so one source's refusals do not set any other source's
`Retry-After`. A carrier pipe refused on a connect rate a class or the whole
broker shares, or on its source's pipe churn, is likewise given a time spread
at that rate, at most ten seconds away or, if later, when the bucket next
admits; for pipe churn, whose bucket goes at most one burst below empty, that
is at most (burst + 1) ÷ rate, 40 s at the defaults; TCP connections refused there
are told nothing and take no place in it. Inside brokers wait at least the
`Retry-After` before opening another pipe.

The per-source connection rate (`CCB_LIMIT_CONNECT_RATE`) and pending cap
(`CCB_LIMIT_MAX_PENDING`) do not apply to pipes: a pipe is one inside broker,
and a site of thousands behind one address reconnects them all at once after
a broker restart. Pipes have their own per-source pending cap,
`CCB_LIMIT_MAX_PENDING_PIPES`, and their own rate, `CCB_LIMIT_PIPE_CHURN_RATE`.
A pipe spends a token of its source's churn only if it was established --
not refused by the broker itself, at a session limit, for its token, or at
the HTTPS limits -- and closed before it was authorized, within the
probation (`CCB_CARRIER_PIPE_PROBATION`) plus 10 s of being established. A
pipe that lived longer is not churn, and with the probation off no pipe
spends. A pipe the broker itself closed -- its probation or first-bytes
deadline -- spends nothing while the broker's own pending connections are
high or for a minute after the source hit its pending cap, since the broker
may be the slow one; a pipe its peer closed always spends. A source that
ran a command as a real identity (not `CLAIMTOBE`, anonymous or unmapped;
see [Vouching](#vouching)) within `CCB_LIMIT_VOUCH_TIME` draws on a
budget of four times the rate and burst, so failing neighbours behind a
shared address do not close out the inside brokers that authorize; a
registration alone, whose identity is whatever the pool accepts, does not
earn it. An inside broker whose pipe is authorized
reconnects as often as it needs to; a source that opens pipes and drops
them is refused new ones once its burst is spent, until the bucket refills.
The bucket goes at most one burst below empty, so such a source waits at
most (burst + 1) ÷ rate, 40 s by default.

An HTTPS carrier session keeps its ID for 30 s after it starts, in a set of
at least 100,000 IDs. One address (one /64 for IPv6) may start new HTTPS
sessions at a sixteenth of the set at once, refilled over 30 s, so it holds
at most an eighth of the set; past that its SYNs and first requests are
refused with 503 and a `Retry-After` of when its allowance next has room,
spread at the rate it refills.

A pipe is pending, and not yet authorized, until a command over it is
authorized (an authenticated `CCB_REGISTER` or `CCB_PROXY_CONNECT`), or until
it closes. With `CCB_CARRIER_AUTH = token`, a pipe is authorized when its
token is verified. With `CCB_CARRIER_PIPE_PROBATION = 0`, where pipes
that are never authorized are expected, a pipe is checked against the
pending-pipes cap as it opens but does not hold a place there; nothing then bounds
the pipes one source holds unauthorized except
`CCB_CARRIER_MAX_UNAUTHORIZED_PER_SOURCE`, which such a broker should set
unless its tunnels all arrive through one proxy. A locked-out source's HTTPS
carrier SYN is refused too, before a session is offered.

Until a pipe is authorized it holds at most
`CCB_CARRIER_MAX_UNAUTHORIZED_STREAMS` streams (default 4) open at once. Each
stream may buffer up to 256 KiB, the window yamux gives every stream. A
stream past the cap is closed as it arrives, not queued, and is not scored;
whatever it sends before its peer closes it is read and discarded. The cap
lifts when the pipe is authorized, and with `CCB_CARRIER_PIPE_PROBATION = 0`
it applies only if set. A burst of streams past the cap -- outbound
connections an inside broker queued while its pipe was down -- costs those
connections a retry and never closes the pipe. While 256 refused streams
are still open the pipe takes no new ones until some close or it is
authorized; meanwhile yamux holds up to 256 waiting and resets any past
that. A pipe holding that many refused streams costs about 5 MiB, so the
broker-wide `CCB_CARRIER_MAX_UNAUTHORIZED` of 1024 bounds it at about
5 GiB. A pipe not yet authorized is closed if its peer sends more than 64 KiB
on one refused stream (scored, below).

The bytes the broker holds for a pipe until it is authorized count against
the byte caps: see [Bytes held before authorization](#bytes-held-before-authorization).

While a pipe is not yet authorized, what its streams do is scored against the
address it came from, exactly as for a TCP connection from that address (see
[What is scored](#what-is-scored)), and a new stream over it is refused, and
the pipe closed, once that address is locked out. Once the pipe is
authorized, its streams count against their class only.

A refusal for capacity -- a rate, the pending caps, the byte caps, the
unauthorized caps, the carrier's session limit, a stream over the stream cap,
the admission priorities, an HTTPS allowance -- never scores. After a broker restart every inside
broker reconnects at once, and many are refused until the others are
authorized.

## Bytes held before authorization

The broker counts the bytes it holds for connections and carrier pipes not
yet authorized:

- an HTTPS carrier session's receive and send buffers, and each request body
  while it is read;
- yamux's buffers for each stream of a carrier pipe: what the peer sent that
  the broker has not yet read, including streams refused over
  `CCB_CARRIER_MAX_UNAUTHORIZED_STREAMS` until they are drained. A stream
  yamux resets because its queue of streams awaiting accept is full is not
  counted;
- CEDAR's frame buffers for a connection still in its security handshake,
  until it reaches its command handler or closes.

A WebSocket pipe holds no message buffers of its own; what its peer sends is
in yamux's buffers. A pipe's bytes, and the CEDAR buffers of its streams,
stop counting when it is authorized or closes; a stream over an authorized
pipe is authorized traffic and is not counted. An inside broker's pipe holds
about a KiB while it registers, plus its largest handshake message, counted
about twice over WebSocket (yamux's buffer and CEDAR's) and three times over
HTTPS (also the request body while it is read and the session's receive
buffer).

While a connection is in its security handshake, CEDAR accepts no message
over 256 KiB from it: a larger one closes the connection and scores
`message_too_large` (see [What is scored](#what-is-scored)).

The bytes count against the pipe's source, its class and the broker:

| Knob | Scope | Default |
|---|---|---|
| `CCB_LIMIT_MAX_PENDING_BYTES` | per source | 128 MiB |
| `CCB_LIMIT_MAX_PENDING_BYTES_CLASS` | per class | 384 MiB |
| `CCB_LIMIT_MAX_PENDING_BYTES_TOTAL` | broker-wide | 512 MiB |

A source's **fair share** of the class's or the broker's cap is the cap
divided by one more than the number of sources holding bytes against it,
counting the source itself, and never less than 1 MiB. From seven eighths of
the class's or the broker's cap:

- a source is refused new connections, new pipes and further bytes once it
  would hold more than its fair share, or more than twice it if it is vouched
  for (see [Vouching](#vouching));
- a source holding more than 1 MiB may not take the class or the broker past
  fifteen sixteenths of its cap: the last sixteenth is kept for sources
  holding little.

A source holding nothing is always admitted, unless the [admission
priorities](#automatic-admission-priorities) refuse it. These refusals are
for capacity and never score.

| What | Refused how |
|---|---|
| A new connection or pipe from a source holding its whole `CCB_LIMIT_MAX_PENDING_BYTES`, or, past seven eighths, over its fair share or holding more than 1 MiB past fifteen sixteenths | Refused at accept: a carrier pipe with `503` and `Retry-After`. A source holding nothing is admitted, unless the admission priorities refuse it. |
| Bytes that would take the source past its cap | Refused, and the pipe or connection closed. If it held bytes itself, the source is scored (`byte_cap`), once per pipe or connection. |
| Bytes that would take the class or the broker past its cap, or, past seven eighths, a source over its fair share or past fifteen sixteenths | Refused. In an HTTPS carrier request's body or the data it carries, the request is answered `503` with `Retry-After` and the session stays. Anywhere else -- data on a pipe's streams not yet read, what the broker sends over a pipe, or a CEDAR connection's frame buffers -- the pipe or connection is closed. |

From half of `CCB_LIMIT_MAX_PENDING_BYTES_TOTAL`:

- a new HTTPS carrier session without a token from a source over its fair
  share of the broker's cap starts with a 64 KiB window and 64 KiB requests,
  raised to the usual sizes when it is authorized;
- a source holding bytes, but no more than its fair share, is not scored for
  handshakes cut off part-way (see [What is scored](#what-is-scored)).

Only the per-source cap scores. A handshake cut off part-way, within ten
seconds of its connection or pipe being refused bytes at the class's or the
broker's cap while its source held no more than its fair share, does not
score either, and a pipe closed then spends none of its source's pipe churn;
after a refusal for its fair share, both count. New TCP
connections are refused the same way
as pipes, at accept. `CCB_LIMIT_MAX_PENDING_BYTES_TOTAL = 0` turns the broker-wide cap
off; each class cap is off at 0 too. The bytes held broker-wide are published
as `CCBPendingBytes` ([MONITORING.md](MONITORING.md)).

## Examples

### Offsite clients get less

```
CCB_LIMIT_CLASSES = OFFSITE CAMPUS

# Everything that is not campus.
CCB_LIMIT_OFFSITE_NETWORKS = 0.0.0.0/0, ::/0
CCB_LIMIT_OFFSITE_CONNECT_RATE = 10
CCB_LIMIT_OFFSITE_CONNECT_BURST = 100
CCB_LIMIT_OFFSITE_REGISTER_RATE = 1
CCB_LIMIT_OFFSITE_REGISTER_BURST = 20
CCB_LIMIT_OFFSITE_REQUEST_RATE = 5
CCB_LIMIT_OFFSITE_REQUEST_BURST = 50
CCB_LIMIT_OFFSITE_MAX_PENDING = 32
# All offsite sources together.
CCB_LIMIT_OFFSITE_REGISTER_CLASS_RATE = 50
CCB_LIMIT_OFFSITE_REGISTER_CLASS_BURST = 500
CCB_LIMIT_OFFSITE_MAX_REGISTRATIONS_CLASS = 20000

# Campus, including the access points, is not limited per source.
CCB_LIMIT_CAMPUS_NETWORKS = 10.0.0.0/8, 192.0.2.0/24, 2001:db8::/32
CCB_LIMIT_CAMPUS_CONNECT_RATE = 0
CCB_LIMIT_CAMPUS_REQUEST_RATE = 0
CCB_LIMIT_CAMPUS_MAX_PENDING = 0
```

`OFFSITE` covers everything, but `CAMPUS` is more specific, so campus
addresses land in `CAMPUS`. Every limit a class does not set comes from the
default class.

### Streaming: a bandwidth budget for the broker and for one site

```
# The broker relays at most 2 GB/s in all.
CCB_LIMIT_BANDWIDTH_TOTAL_RATE = 2G

CCB_LIMIT_CLASSES = REMOTE_SITE
CCB_LIMIT_REMOTE_SITE_NETWORKS = 198.51.100.0/24
# The site's whole link: 100 MB/s across all its relays.
CCB_LIMIT_REMOTE_SITE_BANDWIDTH_CLASS_RATE = 100M
# No one relay may take more than 20 MB/s of it.
CCB_LIMIT_REMOTE_SITE_BANDWIDTH_SPLICE_RATE = 20M
CCB_LIMIT_REMOTE_SITE_MAX_SPLICES_CLASS = 2000
```

A relay draws on the limits of **both** its ends: the requester's class and
the target's. A site's budget therefore holds whichever side of the relay the
site is on. For the outbound proxy, the target side is the address the broker
actually dialed. Bandwidth sizes take `K`, `M` and `G`, which are powers of
1024.

A paced relay copies in userspace. An unpaced one keeps the kernel's
zero-copy path, so leave bandwidth unlimited for networks that do not need it.

### Protecting a fragile network from the outbound proxy

```
CCB_LIMIT_CLASSES = LEGACY_CLUSTER
CCB_LIMIT_LEGACY_CLUSTER_NETWORKS = 203.0.113.0/24
CCB_LIMIT_LEGACY_CLUSTER_MAX_SPLICES_CLASS = 50
CCB_LIMIT_LEGACY_CLUSTER_TARGET_REQUEST_RATE = 2
CCB_LIMIT_LEGACY_CLUSTER_TARGET_REQUEST_BURST = 10
```

`TARGET_*` limits are chosen by the class of the registered daemon's address,
so this protects the daemons in `203.0.113.0/24` from every requester.

### Turning it all off

```
CCB_LIMIT_ENABLE = false
```

This turns source lockouts off too.

## Classes by ASN

A class can list origin AS numbers instead of, or as well as, networks. A
`POOL` class can list the ASNs of the pool's sites and their providers;
everything else falls into `DEFAULT`, whose class-wide limits then bound all
unknown networks together.

htc-ccb maps addresses to ASNs with the RouteViews prefix-to-AS files that
CAIDA publishes, one for IPv4 (`routeviews-prefix2as`) and one for IPv6
(`routeviews6-prefix2as`), at
<https://publicdata.caida.org/datasets/routing/>. New files are published
daily. It names the organizations that hold those ASNs, in log lines, with
CAIDA's AS Organizations dataset, at
<https://publicdata.caida.org/datasets/as-organizations/>, published monthly
to quarterly.

By default the broker downloads both itself and keeps them current
([Downloading the data](#downloading-the-data)). A broker without outbound
access can be given files instead
([Keeping the files yourself](#keeping-the-files-yourself)).

### Terms of use

Both datasets are covered by the CAIDA Acceptable Use Agreement for
Publicly Accessible Datasets,
<https://www.caida.org/about/legal/aua/public_aua/>. It grants a limited,
non-exclusive, non-transferable license to copy, modify and use the data. A
publication that uses the data, including a web page or a public
presentation, must cite it, and must be reported to CAIDA:

- The CAIDA UCSD Routeviews Prefix to AS mappings Dataset for IPv4 and
  IPv6, <dates used>,
  <https://www.caida.org/catalog/datasets/routeviews-prefix2as/>
- The CAIDA AS Organizations Dataset, <dates used>,
  <https://www.caida.org/catalog/datasets/as-organizations>,
  doi:10.21986/CAIDA.DATA.AS-TO-ORG-MAPPING

Questions about the terms go to data-info@caida.org.

### Downloading the data

The broker downloads the data into `CCB_LIMIT_ASN_DOWNLOAD_DIR`, by default
`$(SPOOL)/htc-ccb-asn`, and builds its tables from it. It does this unless
`CCB_LIMIT_ASN_FILES` names files of your own, and it does not on an inside
broker (one with `CCB_OUTBOUND_NEXT_HOP` set); `CCB_LIMIT_ASN_DOWNLOAD =
true` turns it on in either case. Add the directory to
`VALID_SPOOL_FILES`, or `condor_preen` removes it:

```
VALID_SPOOL_FILES = $(VALID_SPOOL_FILES) htc-ccb-asn
```

The packaged `htc-ccb.conf` has this line, but an upgrade keeps a copy of
that file you have edited as it was. At startup and on reconfig the broker
logs `condor_preen will remove this file from SPOOL; add its name to
VALID_SPOOL_FILES` for the download directory, and for
`CCB_SESSION_CACHE_FILE` and its SQLite `-wal` and `-shm` files, when either
is directly in SPOOL and not listed. It matches the list as `condor_preen`
does: case-sensitively, with `*` the only wildcard. The line it suggests for
the session cache ends in `*`, so that it covers all three files.

The directory must be an absolute path. The broker creates it if its parent
exists, and does not download into it if it is a symbolic link, is owned
by another user, or can be written by its group or others: whoever can
write there chooses the table sources are classified by. A directory
created ahead of time as root, or made a symbolic link, is refused with
`download directory:` in the log; give it to the user the broker runs as
(`chown condor: /var/lib/condor/spool/htc-ccb-asn`, mode 755), and point
`CCB_LIMIT_ASN_DOWNLOAD_DIR` at the real directory rather than a link. One process at a
time downloads into a directory; another broker sharing it loads what the
first downloads, and does not check again what the first checked within
half an interval.

What it fetches:

- Once a day, each prefix-to-AS directory's `pfx2as-creation.log`, and the
  newest file it lists if that is not the one the broker has. The newest is
  the latest by the log's time; an entry dated more than two days ahead is
  ignored. A file listed with a lower sequence number than the one
  installed from the same directory is older, and is not fetched.
- Once a week, the AS Organizations directory's
  `latest.as-org2info.txt.gz`, if it has changed.

Each request after the first is conditional (`If-None-Match` and
`If-Modified-Since`), so a check with nothing new transfers a few hundred
bytes. Requests go through the proxy named by `HTTPS_PROXY`, `HTTP_PROXY`
and `NO_PROXY`, and name the software and nothing else:
`User-Agent: htc-ccb/<version> (+https://github.com/bbockelm/golang-ccb)`.
A redirect from https to http is refused. A file may be at most 64 MiB, and
decompress to at most 512 MiB.

When it checks:

- Each broker picks a random time of day (of week, for the organizations
  file) when it starts, and checks at that time plus up to an hour of
  jitter, at least half an interval after its last check.
- A broker that starts with intact files checked within the interval does
  not fetch until its next scheduled check. One that starts with none, or
  with stale or damaged ones, first checks one to eleven minutes after
  starting.
- After a network error, a 408, 429 or 5xx response, a file damaged in
  transit (cut short, or a corrupt gzip stream), or a write that failed, it
  retries after a random wait of up to 5 minutes, doubling with each
  failure in a row up to 12 hours (at least a minute each time). A success
  resets it.
- After any other 4xx, or a file it refused, it waits for its next
  scheduled check.
- It never tries before a `Retry-After` the server sent, up to one
  interval.
- An attempt is recorded as a failure, with its backoff, before its first
  request, and the outcome replaces that record. The failure count and when
  the next attempt may be made are kept across restarts, so a broker that
  restarts often, or dies part-way through an attempt, does not fetch more
  often.
- One request is in flight at a time.

Each file is checked before it is used: it must decompress in full, parse,
have prefixes of its family (or, for the organizations file, AS numbers
that name an organization), have at least half as many as the file it
would replace, and not be a gzip stream inside another. A complete file
that fails these checks is refused: it is logged and not downloaded again,
and every check that finds it still the newest counts as a failure until a
newer one is published. A file damaged in transit is not refused; it is
fetched again. The same bytes damaged the same way twice are the server's
file, not the network, and are refused.

What it keeps, in the download directory:

| File | Contents |
|---|---|
| `pfx2as-v4.gz`, `pfx2as-v6.gz`, `as2org.gz` | The files in use, with the server's modification time. |
| `pfx2as-v4.prev.gz`, `pfx2as-v6.prev.gz`, `as2org.prev.gz` | The files they replaced. |
| `state.json` | Where each file came from, the server's validators, its SHA-256, and the times of the last attempt, the last success and the next attempt allowed. |
| `.lock` | Held while a process downloads. |

A new file is written to a temporary file in the directory, flushed to disk
and renamed into place, so the files in use are never partly written.

At startup, and on reconfig, the broker loads the files in the directory
before it downloads anything. If a current file does not load it uses the
previous one, logs `prefix-to-AS files did not all load; using the ones
that did` (or `AS organization file did not load; using the previous
one`), and counts the failure. A file that no longer matches what was
downloaded is fetched again one to eleven minutes after the startup or
reconfig that found it, unless a backoff is in force.
After a download the broker loads the new file at once; no reconfig is
needed, and rate-limit state is kept.

A broker with no files and no network starts without them. Classes that
list ASNs then match no source, and the broker logs `prefix-to-AS data not
downloaded yet; network classes that list ASNs match no source until it
is`. Failed downloads are logged at warning level once an hour at most, and
counted in the collector ad ([MONITORING.md](MONITORING.md)).

`CCB_LIMIT_ASN_FILES` and the download together build one table from both;
a file of your own can add prefixes the public data lacks. Each source is
loaded on its own if the two do not load together, so a missing file of
yours does not keep out the downloaded data, nor the reverse.

#### A mirror

Point the broker at a copy of the directories, served over http or https
with the same layout: `pfx2as-creation.log` and the files it lists, and
`latest.as-org2info.txt.gz`.

```
CCB_LIMIT_ASN_DOWNLOAD_URL_V4  = https://mirror.example.org/routeviews-prefix2as
CCB_LIMIT_ASN_DOWNLOAD_URL_V6  = https://mirror.example.org/routeviews6-prefix2as
CCB_LIMIT_ASN_ORG_DOWNLOAD_URL = https://mirror.example.org/as-organizations
```

#### Turning it off

```
CCB_LIMIT_ASN_DOWNLOAD     = false
CCB_LIMIT_ASN_ORG_DOWNLOAD = false
```

`CCB_LIMIT_ASN_ORG_DOWNLOAD` follows `CCB_LIMIT_ASN_DOWNLOAD` unless set.
Turning a download off drops its table.

### The files

Each line of a prefix-to-AS file is one prefix and its origin,
tab-separated:

```
192.0.2.0	24	64496
198.51.100.0	24	64497_64498
203.0.113.0	24	64499,64500
```

The third field is one AS number; or a multi-origin set, joined by `_`, for a
prefix announced by more than one AS; or an AS set, joined by `,`, for the
origin of an aggregated route. The two can be combined. Every AS number in
the field counts as an origin of the prefix.

An address takes the origins of the most specific prefix containing it. A
file may be gzip-compressed, as CAIDA's are; htc-ccb recognises that from the
file's first bytes, whatever its name. The prefix length and AS numbers are
plain decimal, with no sign. An IPv4-mapped prefix such as
`::ffff:192.0.2.0/120` is read as the IPv4 prefix it maps; one wider than
`/104` (an IPv4 `/8`) is skipped. A line that does
not parse is skipped, counted, and logged with up to five examples. A file
that cannot be read in full, that has a line longer than 1 MiB, or that has
no line that parses, fails the load.

A full IPv4 and IPv6 table takes about 20 MB of memory and under a second to
load. A lookup takes well under a microsecond.

The AS Organizations file has two sections, each introduced by a
`# format:` line naming its `|`-separated fields: AS records (`aut`, the AS
number, and `org_id`) and organization records (`org_id`, `org_name`,
`country`). htc-ccb keeps each AS number's organization name and country.

### Keeping the files yourself

For a broker without outbound access, fetch the prefix-to-AS files
elsewhere and name them in `CCB_LIMIT_ASN_FILES`. The files' directory
lists them in `pfx2as-creation.log`, one per line: a sequence number, a Unix
time, and the file's path relative to the directory. A daily cron job can
fetch the newest, check it, and rename it into place, so the broker never
reads a half-written file:

```sh
#!/bin/sh
set -e
base=https://publicdata.caida.org/datasets/routing
dir=/var/lib/condor/pfx2as
trap 'rm -f "$dir"/*.tmp' EXIT
for set in routeviews-prefix2as:v4 routeviews6-prefix2as:v6; do
    name=${set%%:*}
    out=$dir/${set##*:}.pfx2as.gz
    path=$(curl -fsS "$base/$name/pfx2as-creation.log" |
        awk '!/^#/ && NF >= 3 { p = $3 } END { print p }')
    [ -n "$path" ] || exit 1
    curl -fsSR -o "$out.tmp" "$base/$name/$path"
    gzip -t "$out.tmp"
    mv "$out.tmp" "$out"
done
condor_reconfig
```

`curl -R` gives each file CAIDA's modification time, so
`CCBASNTableDataTime` says how old the data is, and a file downloaded again
unchanged is not reread. `condor_reconfig` needs `ADMINISTRATOR`
authorization, and reconfigures the `condor_master` and every daemon it runs
on the host.

### Configuration

```
CCB_LIMIT_CLASSES = POOL

# The pool's sites and their providers.
CCB_LIMIT_POOL_ASNS = AS64496, AS64497, AS64498, 64499
CCB_LIMIT_POOL_REGISTER_RATE = 10
CCB_LIMIT_POOL_REGISTER_BURST = 1000

# Every other network, together.
CCB_LIMIT_CONNECT_CLASS_RATE = 100
CCB_LIMIT_CONNECT_CLASS_BURST = 1000
CCB_LIMIT_REGISTER_CLASS_RATE = 5
CCB_LIMIT_REGISTER_CLASS_BURST = 100
CCB_LIMIT_MAX_REGISTRATIONS_CLASS = 500
CCB_LIMIT_MAX_SPLICES_CLASS = 200

# A class takes the default class's values for what it does not set, so
# lift the class-wide limits for POOL.
CCB_LIMIT_POOL_CONNECT_CLASS_RATE = 0
CCB_LIMIT_POOL_REGISTER_CLASS_RATE = 0
CCB_LIMIT_POOL_MAX_REGISTRATIONS_CLASS = 0
CCB_LIMIT_POOL_MAX_SPLICES_CLASS = 0
```

With files of your own, add
`CCB_LIMIT_ASN_FILES = /var/lib/condor/pfx2as/v4.pfx2as.gz, /var/lib/condor/pfx2as/v6.pfx2as.gz`.

AS numbers may be written `AS64496` or `64496`. Lookups follow these rules:

- A CIDR network wins over an ASN. A source in any class's
  `CCB_LIMIT_<CLASS>_NETWORKS` is in that class, by longest prefix as
  usual, whatever its ASN. A catch-all class leaves nothing to match by ASN
  in its family: `0.0.0.0/0` covers every IPv4 source, `::/0` every IPv6
  one.
- A source is in an ASN class if any origin of its prefix is listed in it.
  If its origins are listed in more than one class, it is in the one that
  comes first in `CCB_LIMIT_CLASSES`.
- An AS number may be listed in one class only. htc-ccb refuses a
  configuration that lists one in two.
- A class needs `CCB_LIMIT_<CLASS>_NETWORKS`, `CCB_LIMIT_<CLASS>_ASNS`, or
  both. `CCB_LIMIT_<CLASS>_ASNS` with neither `CCB_LIMIT_ASN_FILES` nor the
  download is an error.

Prefix-to-AS data without any ASN class is allowed: the lockout logs and
records then name each source's ASNs, and the logs the organizations that
hold them.

### Loading and reloading

htc-ccb loads the files at startup. On reconfig it rereads them if a file's
size or modification time has changed, and rebuilds the table only if their
contents have. Removing `CCB_LIMIT_ASN_FILES`, with the download off, drops
the table.

If the files cannot be loaded:

- With a table in force, the broker keeps it, applies the rest of the
  reconfigured limits, and logs `prefix-to-AS data not reloaded; keeping the
  table in force` with the files that table came from.
- With no table in force and a class that lists ASNs, a broker that does
  not download the data does not start, or the reconfig is refused and the
  previous policy stays. A broker that downloads it starts, or applies the
  reconfig, without a table, and logs `prefix-to-AS data not loaded`.
- With no table in force and no class that lists ASNs, the broker logs
  `prefix-to-AS data not loaded`, and starts or applies the reconfig without
  a table.

Each failure is counted in `CCBASNTableLoadFailures`, unless the reconfig
was refused for another reason.

A source whose class changes with a new table is treated as a reconfig that
changes networks treats it: its scores and lockouts move to its new class,
and a lockout lifts if the new class has that track off.

The collector ad describes the table in use and the downloads
([MONITORING.md](MONITORING.md)). `CCBASNTableDataTime` is the modification
time of the oldest file; alert when it is more than a few days old:

```sh
condor_status -subsystem CCB -const 'time() - CCBASNTableDataTime > 3 * 86400'
```

## What limits do not do

Limits decide how often and how much. They never decide **who**: refusing a
network outright is `ALLOW_*` / `DENY_*`, which htc-ccb enforces per command
as the collector's CCB does. A refused registration is retried by the
daemon's CCB client, and a refused request fails that one connection attempt.
Neither changes a daemon's CCB contact.

## Source lockouts

Rate limits treat a connection that fails the same as one that succeeds. On
top of them, htc-ccb scores each source by what it does wrong and, once the
score is high enough, refuses that source's connections for a while, longer
each time it comes back.

Lockouts are enforced by default. `CCB_LIMIT_BAN_MODE = observe` makes the
broker score, log and journal what it would lock out while refusing nothing;
`off` turns lockouts off.

### What is scored

A source has two scores, the **probe** track and the **auth** track, with
their own thresholds and lockout lengths.

**Probe track**: connections that never spoke CEDAR. Nothing HTCondor ships
does any of these, so the lockouts are long.

| Event | Score |
|---|---|
| Sent bytes that are not a CEDAR frame (an HTTP request, a TLS ClientHello, an SSH banner) | 5 |
| Held the connection until the handshake deadline without sending a byte | 2 |
| Sent part of a CEDAR frame, then stalled until the deadline or failed | 1 |
| Sent a command the broker has no handler for, without a security handshake | 1 |
| Sent `CCB_REVERSE_CONNECT` for a request the broker is not waiting on | 1 |
| Closed before sending a byte | `CCB_LIMIT_PROBE_WEIGHT_EMPTY`, default 0 |
| Opened a carrier pipe that was not authorized and sent no command over it within `CCB_CARRIER_PIPE_FIRST_BYTES` (not while the broker is saturated, as below) | 2 |
| Sent a POST to the carrier path whose body is not an HTTPS carrier SYN (`not_carrier`) | 1 |
| On a carrier pipe not yet authorized, sent more than 64 KiB on a stream the broker had closed for being over `CCB_CARRIER_MAX_UNAUTHORIZED_STREAMS`; the pipe is closed (`stream_overrun`) | 5 |
| Before its handshake completed, sent a CEDAR message over 256 KiB; or before its carrier pipe was authorized, sent a WebSocket message over the read limit, or an HTTPS carrier request body over the body limit. The connection, pipe or request is refused (`message_too_large`) | 5 |
| A pipe or connection that held bytes before it was authorized, closed because its source held `CCB_LIMIT_MAX_PENDING_BYTES` (`byte_cap`) | 2 |

**Auth track**: CEDAR peers that failed security. In an HTCondor pool this is
nearly always a misconfiguration (an expired token, a rotated signing key, a
missing `ALLOW_DAEMON` entry), so the lockouts are short.

| Event | Score |
|---|---|
| Credential rejected (`auth_failed`), key exchange failed, resumed session's key did not match | 2 |
| Authenticated, but not authorized for the command (`level_not_granted`, `outside_limits`) | 2 |
| No common authentication or encryption method, policy mismatch, no credential offered, client gave up | 1 |
| Session lacks the security the command requires; unknown command after the handshake | 1 |
| Connection failed or hit the deadline after the command was read | 1 |
| Resumed a session the broker no longer has (`session_not_found`) | 0 |
| Carrier token refused (`bad_token`) | 2 |
| Carrier upgrade or HTTPS carrier SYN without the token the listener requires (`no_token`) | 1 |

`session_not_found` is what every client gets once after a broker restart.

These never score:

- a refusal by the rate limits, the pending caps or a lockout; a new
  connection or pipe refused by a byte cap; bytes refused at a class or
  broker-wide byte cap; a refusal by the admission priorities or an HTTPS
  allowance;
- a command handler failing, a request timing out, a target that cannot be
  reached;
- the broker shutting down or reconfiguring;
- connections over an authorized carrier pipe, or over a carrier that is not
  a WebSocket or HTTPS one, connections an inside broker receives through its
  upstream registration, and loopback unless `CCB_LIMIT_LOOPBACK` is set.
  These carrier connections count toward their class's total in the log, and
  are never locked out. Connections over a carrier pipe not yet authorized
  score against the address the pipe came from (see
  [Carrier pipes](#carrier-pipes)).

A connection that is cut off part-way through its handshake, or that stalls
after part of a frame, does not score while the broker is saturated: while
more than half of its pending-connection allowance is in use, while at least
half of `CCB_LIMIT_MAX_PENDING_BYTES_TOTAL` is in use and the source holds
bytes but no more than its fair share (see
[Bytes held before authorization](#bytes-held-before-authorization)), or for a minute after
the source hit its `CCB_LIMIT_MAX_PENDING` or `CCB_LIMIT_MAX_PENDING_PIPES`
cap or its class hit `CCB_LIMIT_MAX_PENDING_CLASS`. Nor does one on a
connection, or a stream of a carrier pipe, that the broker refused bytes
within the last ten seconds at a class or broker-wide byte cap while its
source held no more than its fair share (see
[Bytes held before authorization](#bytes-held-before-authorization)). A connection that sent
nothing at all still scores.

### Thresholds and lockout lengths

Each score is a bucket that drains by one every `PENALTY_DECAY` seconds. When
it reaches `PENALTY_BURST`, the source is locked out and the bucket empties.

| Track | Burst | Decay | Tolerated indefinitely | First lockout | Longest lockout |
|---|---|---|---|---|---|
| probe | 20 | 60 s | one non-CEDAR probe every 5 minutes | 10 minutes | 24 hours |
| auth | 60 | 10 s | 3 rejected credentials a minute | 1 minute | 15 minutes |

Each lockout lasts twice as long as the last, up to the longest. A source's
lockout count is forgotten after `CCB_LIMIT_BAN_MEMORY` (24 hours) without
one. A whole site whose tokens have expired is locked out for 1, 2, 4, 8, then
15 minutes at a time, and is back within 15 minutes of fixing them.

A lockout refuses new connections at accept, before anything is read; they
cost neither a handshake nor a pending slot, and retrying never makes a
lockout longer. Connections and registrations the source already holds are
left alone. A lockout always ends on its own.

### Vouching

A source behind a NAT is many daemons. A source is **vouched for**, and never
locked out, while it:

- holds a CCB registration made as a real identity, or held one within
  `CCB_LIMIT_VOUCH_TIME` (1 hour); or
- ran a command within `CCB_LIMIT_VOUCH_TIME` as a real identity at a level
  above `READ`; or
- holds a carrier pipe opened from it and authorized by a verified token or
  by a command from a real identity, or held one within
  `CCB_LIMIT_VOUCH_TIME`. Behind a site proxy every inside broker arrives from
  the proxy's address, so one such pipe vouches for all of them.

A **real identity** is an authenticated one that is not anonymous, not
unmapped and not `CLAIMTOBE`. A pipe authorized by a `CLAIMTOBE` command
still gets an authorized pipe's limits, but does not vouch.

A command at `READ` never vouches, since many pools grant `READ` to anyone.

A vouched source is still scored and rate limited. When its score reaches
the threshold, the broker logs `source would be locked out, but is vouched
for` at most once an hour per source.

### Health checks

Load-balancer and Kubernetes `tcpSocket` health checks connect and close
without sending a byte. That scores 0 by default, so a broker never locks out
its own health checker. The cost is that a plain connect scan is never
locked out either. To score it, set `CCB_LIMIT_PROBE_WEIGHT_EMPTY`, and put
the health checkers' addresses in a class with
`CCB_LIMIT_<CLASS>_PROBE_BAN = false`.

### Classes

Lockouts use the rate limits' classes and source prefixes. Every lockout knob
except `CCB_LIMIT_BAN_MODE`, `CCB_LIMIT_BAN_MEMORY` and
`CCB_LIMIT_MAX_BANNED_SOURCES` can be set per class, and a class takes the
default class's value for any it does not set. A source is scored and locked
out within its own class, so an address in a class with a track off is never
refused because a neighbour in another class shares its prefix. There are no
class-wide or broker-wide lockouts.

```
CCB_LIMIT_BAN_MODE = enforce
CCB_LIMIT_CLASSES = CAMPUS

# Never lock out campus over credentials; probes still count.
CCB_LIMIT_CAMPUS_NETWORKS = 10.0.0.0/8
CCB_LIMIT_CAMPUS_AUTH_BAN = false
```

A reconfig keeps scores, lockout counts and lockouts, moving them to the
source a changed class or prefix now puts them in. A lockout lifts at once
if its source is now exempt or in a class with that track off: to unlock a
source, put it in such a class and run `condor_reconfig`. A change of
`CCB_LIMIT_BAN_MODE` applies to lockouts already in force: switching to
`enforce` starts refusing them at once, and `off` lifts them all.

When more sources are being scored than `CCB_LIMIT_MAX_TRACKED_SOURCES`, a
new source is not scored and so never locked out; it is counted in the log.
Past `CCB_LIMIT_MAX_BANNED_SOURCES` lockouts at once, a new lockout is logged
and not enforced.

### Logs

| Message | Level | When |
|---|---|---|
| `source locked out` | Warn | A lockout starts. Gives the source, class, track, duration, lockout count and what it was scored for, e.g. `probe: non_cedar ×4 (tls ×3, http ×1)`. With prefix-to-AS data loaded, `asn` gives the source's origin ASNs when the lockout started, e.g. `AS64496,AS64497`, here and in the lockout lines below; with the AS Organizations file loaded, `asn_org` names their holders, e.g. `AS64496 Example Networks, Inc. (US)`. |
| `source would be locked out (observe mode)` | Warn | The same, in observe mode. |
| `source lockout ended` | Info | A lockout ends, with how many connections it refused. |
| `source lockout lifted by reconfig` | Info | A reconfig lifted it. |
| `source would be locked out, but is vouched for` | Warn | At most hourly per source. |
| `rate limit refusals` with `scope=locked-out` | Warn | Every minute: lockout refusals by track, with the most-refused sources. |
| `lockout scores` | Info | Every minute with scoring: the score added per class and track. |

The wording of log messages may change between releases. Automation should
read the audit journal.

### The audit journal

With `CCB_AUDIT_LOG` set, each lockout is recorded in the audit journal, one
record when it starts and one when it ends however many connections it
refuses. These records are not rate limited and are in the journal's hash
chain.

| `Type` | When | Fields |
|---|---|---|
| `app.ccb.lockout.start` | A lockout starts. | `Subject`: the source (an address or prefix). `Peer`: the address that earned it. `Reason`: `probe` or `auth`. `Outcome`: `enforced`, or `observed` in observe mode. `Details`: `Class`, `Duration` and `Until` (seconds), `Strike`, `Mode`, `Reasons` (count per reason, e.g. `auth_failed`), and `Methods` (auth) or `Fingerprints` (probe: `tls`, `http`, `ssh`, `other`). |
| `app.ccb.lockout.end` | A lockout ends. | As above, with `Details.Refused`: the connections it refused, or would have refused in observe mode. `Outcome` and `Mode` are the mode in force when it ended. |
| `app.ccb.lockout.lifted` | A reconfig lifted a lockout. | `Actor`: `daemon`. `Details.Cause`: `exempt`, `track_off`, `mode_off`, or `rekeyed` when a widened prefix merged two lockouts and the longer one stands; and `Refused`. |
| `app.ccb.lockout.vouched` | A vouched source reached its threshold. At most hourly per source. | `Details`: `Class`, `Registrations` (held now), `LastVouch`, `Reasons`. |

With prefix-to-AS data loaded, each of these records also has
`Details.ASNs`, the origin AS numbers of `Peer` when the lockout started (for
`vouched`, when the record was made), if the table listed it. A reload of the
table does not change them. Records carry the AS numbers only, not the organizations
that hold them.

`app.ccb.lockout.start` also has `Details.Tier`, `known` or `unknown`: whether
the source's block was known when the lockout started (see [Automatic
admission priorities](#automatic-admission-priorities)); and, when the
lockout halved its ASN budget, `Details.ASNBudgetShrink`, the number of
halvings now in force.

A site that wants the kernel to drop locked-out sources can point fail2ban
at the `app.ccb.lockout.start` records with `Outcome = "enforced"`, using
`Peer` or `Subject` and `Details.Duration`.

### Lockout knobs

| Knob | Scope | Default | Meaning |
|---|---|---|---|
| `CCB_LIMIT_BAN_MODE` | | `enforce` | `enforce`, `observe` or `off`. |
| `CCB_LIMIT_PROBE_BAN` | class | `true` | `false` turns the probe track off. |
| `CCB_LIMIT_AUTH_BAN` | class | `true` | `false` turns the auth track off. |
| `CCB_LIMIT_PROBE_PENALTY_BURST` | class | 20 | Probe score that locks a source out. |
| `CCB_LIMIT_PROBE_PENALTY_DECAY` | class | 60 | Seconds for the probe score to drain by one. |
| `CCB_LIMIT_AUTH_PENALTY_BURST` | class | 60 | Auth score that locks a source out. |
| `CCB_LIMIT_AUTH_PENALTY_DECAY` | class | 10 | Seconds for the auth score to drain by one. |
| `CCB_LIMIT_PROBE_BAN_TIME` | class | 600 | Seconds the first probe lockout lasts. |
| `CCB_LIMIT_PROBE_MAX_BAN_TIME` | class | 86400 | Longest probe lockout, in seconds. |
| `CCB_LIMIT_AUTH_BAN_TIME` | class | 60 | Seconds the first auth lockout lasts. |
| `CCB_LIMIT_AUTH_MAX_BAN_TIME` | class | 900 | Longest auth lockout, in seconds. |
| `CCB_LIMIT_PROBE_WEIGHT_EMPTY` | class | 0 | Probe score of a connection closed before sending a byte. |
| `CCB_LIMIT_VOUCH_TIME` | class | 3600 | Seconds a registration or an authenticated command vouches for its source after it ends. 0 turns vouching off. |
| `CCB_LIMIT_BAN_MEMORY` | | 86400 | Seconds a source's lockout count is remembered after its last lockout. |
| `CCB_LIMIT_MAX_BANNED_SOURCES` | | 100000 | Lockouts held at once. |

## Automatic admission priorities

htc-ccb learns which address blocks its pool uses, and when a resource that
peers share before they are authorized runs short, it gives those blocks
priority. Nothing needs to be configured. Classes still decide a source's
class and its limits; the priorities act within them.

### Known blocks

A block is an IPv4 /24 or an IPv6 /48, whatever `CCB_LIMIT_SOURCE_PREFIX_V4`
and `_V6` are set to. A block becomes **known** when a connection or carrier
pipe from it is authorized as a real identity at `DAEMON` or an
`ADVERTISE_*` level: a CCB registration, a `CCB_PROXY_CONNECT`, a daemon's
update, or a carrier pipe authorized by a verified token or by such a
command. Anonymous, unmapped and `CLAIMTOBE` identities never make a block
known, and neither does a command at `WRITE` alone, though it
[vouches](#vouching) for its source.

| Change | Rule |
|---|---|
| Forgotten | 30 days pass with no such authorization from the block. |
| Demoted | Within 24 hours, at least three distinct sources in the block were locked out, and the block had more lockouts than authorizations. The last 64 lockouts of a block are remembered. A lockout in observe mode does not count. |
| Learned again | A demoted block is learned again on an authorization once its authorizations in the last 24 hours outnumber its lockouts there, or 24 hours after the last lockout that came while it still met the rule for demotion. |

Only blocks that have authorized are remembered, so a flood from new
addresses adds nothing to the table. It holds at most 65536 blocks, and at
most 256 in one IPv6 /32. When the table is full, the block whose last
authorization is oldest of a random sample of 64 is dropped to make room;
when a /32 is, its oldest block. The log says how many were dropped once a
minute.

At startup, and at most every ten minutes on reconfig, the log names the
known origin ASNs, those with the most known blocks first, up to 50:
`known address blocks: the pool is these 12 ASNs`. Without a prefix-to-AS
table it gives the number of known blocks alone.

### Where known blocks are kept

Known blocks are kept in `$(SPOOL)/htc-ccb-trust.json`, or the file
`CCB_TRUST_FILE` names. The broker reads it at startup and replaces it whole,
by renaming a new file into place: at the next minute after a block is
learned, demoted or forgotten, hourly when only the times of the last
authorizations have changed, and at shutdown, which waits up to ten seconds
for it. A file that cannot be read is logged, and the broker starts with no
known blocks. The file keeps each block's lockouts and authorizations of
the last day, so a restart neither undoes a demotion nor makes one. A full
table of busy blocks takes about 10 MB; the file never grows past what the
broker reads back (64 MiB): blocks that do not fit lose that history, the
least recently active first, and then are left out, and the log says so. Times in the file that lie in the future, from
a clock that was wrong, are read as now. Temporary files an interrupted save
left beside it (`htc-ccb-trust.json.tmp-` and digits) are removed at
startup.

`condor_preen` deletes what it does not recognise in `SPOOL`. The packaged
configuration adds the file to `VALID_SPOOL_FILES`; if you replace that
file, keep the line:

```
VALID_SPOOL_FILES = $(VALID_SPOOL_FILES) htc-ccb-trust.json*
```

The broker warns at startup when the file is in `SPOOL` and
`VALID_SPOOL_FILES` does not name it.

### Under pressure

Sources in blocks that are not known are the **unknown tier**. While a
resource is at most three quarters full, or while no block is known, the
priorities change nothing. Past three quarters, a new connection, pipe or
session from the unknown tier, or more bytes for one, is refused once the
unknown tier as a whole would hold more than `CCB_LIMIT_UNKNOWN_SHARE` (15%)
of the resource. Known blocks may use the rest.

| Resource | Refused how |
|---|---|
| Carrier pipes not yet authorized (`CCB_CARRIER_MAX_UNAUTHORIZED`), on a carrier listener without a token | `503`, `Retry-After` from the schedule for pipes not yet authorized |
| TCP connections in their handshake, per class (`CCB_LIMIT_MAX_PENDING_CLASS`) | Closed unread |
| Bytes held before authorization, per class and broker-wide (`CCB_LIMIT_MAX_PENDING_BYTES_CLASS`, `_TOTAL`) | At accept, as above. Bytes refused later are refused as at the class's cap, and do not score a handshake they cut off. |
| HTTPS carrier sessions (`CCB_CARRIER_HTTPS_MAX_SESSIONS`) | `503`, `Retry-After` from the HTTPS session limit's own schedule |

The unknown tier may hold up to three quarters of a resource that nothing
else needs. Once the resource is past three quarters, the unknown tier gets
places back only up to its share, as its holders finish their handshakes or
are closed by the probation.

[Fair share](#bytes-held-before-authorization) applies within each tier: an
unknown source's share is of the unknown tier's share of the cap, among the
unknown sources holding bytes, once the cap is past three quarters; a known
source's share is of the whole cap, among the known sources holding bytes.

After a broker restart, for example, 10,000 inside brokers behind one known
address reconnect while a flood from hundreds of networks opens pipes that
never authorize. The flood holds at most 768 of the 1024 places for pipes not
yet authorized, and the site's brokers take the other 256 as places free,
however many more of them are waiting.

### Per-ASN budgets

With a prefix-to-AS table loaded ([Classes by ASN](#classes-by-asn)), every source also
counts against budgets for its origin ASNs: `CCB_LIMIT_ASN_SHARE` (25%) of
its class's `CCB_LIMIT_MAX_PENDING_CLASS` for TCP connections in their
handshake, and of its class's `CCB_LIMIT_MAX_PENDING_BYTES_CLASS`; and, for
carrier pipes not yet authorized, of `CCB_CARRIER_MAX_UNAUTHORIZED`. Only
sources in the unknown tier are refused at it; known blocks count toward it
and are always admitted. A source the table does not list has no ASN
budget.

The budget's key is the address's origins, as the table gives them: one AS,
`AS64496`, or, for a prefix that more than one AS announces, all of them in
ascending order, `AS64497,AS64498`, which is a key of its own. When a new
table comes into force -- a download, or a reconfig -- new connections are
counted under the keys it gives, what is held stays counted under the key it
was taken under until it is given back, and the known ASNs are counted again.

When a source is locked out, its key's budget halves -- whether or not the
key has known blocks, which the budget never refuses -- down to a quarter
for a key with a known block, so a site not yet known in a large shared
network (a cloud provider's) is not shut out by the rest of that network,
and to a sixteenth for a key with none (but not below 4 places or 1 MiB, or the
whole budget if that is less). It doubles back for each hour after the last
halving. A lockout in observe mode halves nothing. A budget bounds what an
ASN may hold at once: nobody is locked out by ASN, and a lockout still
applies to one source only.

### HTTPS carrier sessions per source

`CCB_CARRIER_HTTPS_MAX_SESSIONS` bounds the HTTPS carrier sessions of all
sources together. Within it:

- A source in a known block is held to nothing of its own until the HTTPS
  session limit is three quarters full, so a site behind one
  TLS-intercepting proxy may use what nobody else needs. Past that, it may
  hold its fair share of the limit among the known sources holding
  sessions, and never less than `CCB_LIMIT_HTTPS_SESSIONS` (64). A refusal
  is logged as a warning, at most once a minute.
- A source in the unknown tier may hold at first 4, at most
  `CCB_LIMIT_HTTPS_SESSIONS`. Each time one of its HTTPS sessions is
  authorized as a real identity (not `CLAIMTOBE`), its allowance doubles,
  up to that cap; for each hour with none, it halves, but not below 4 more
  than the sessions it holds authorized; when one of its sessions is closed
  for not being authorized in time (`CCB_CARRIER_PIPE_PROBATION` or
  `CCB_CARRIER_PIPE_FIRST_BYTES`), it falls to that, if it is above it.

A session over an allowance is refused `503` with a `Retry-After` from the
source's own schedule. WebSocket pipes are not counted.

### Records

With `CCB_AUDIT_LOG` set:

| `Type` | When | Fields |
|---|---|---|
| `app.ccb.trust.known` | A block becomes known. | `Subject`: the block. `Peer`: the address that authorized. `Reason`: `command`, `registration` or `pipe`. `Details`: `Class`, `ASNs`. |
| `app.ccb.trust.demoted` | A known block is demoted. | `Subject`, `Peer` (the source whose lockout demoted it). `Details`: `Class`, `ASNs`, `Lockouts`, `Sources` and `Successes` in the last 24 hours, `Until` (when it may be learned again). |
| `app.ccb.trust.forgotten` | A known block is forgotten. | `Subject`. `Details`: `Class`, `ASNs`, `KnownSince`, `LastSuccess`. |
| `app.ccb.admission.limited` | Once a minute for each resource and class at which the unknown tier's share refused anything, and for each of the ten ASN keys whose budgets refused the most there; the other keys' refusals are folded into one record with `ASNKey` `others`. | `Subject`: what was refused (`pending connections`, `pending bytes`, `unauthorized carrier pipes`, `HTTPS carrier sessions`). `Reason`: `unknown_share` or `asn_budget`. `Details`: `Class`, `Tier`, `Limit`, `Refused` (how many), `Sources` (how many distinct), `Top` (the busiest, `source=count`); for `asn_budget` `ASNKey` and `ASNs`, or for `others` `ASNKeys`, how many keys were folded in. |

Records give AS numbers only. The lockout records say which tier the source
was in ([The audit journal](#the-audit-journal)).

### Knobs

| Knob | Scope | Default | Meaning |
|---|---|---|---|
| `CCB_LIMIT_UNKNOWN_SHARE` | | 15 | Per cent of a resource the unknown tier may hold past three quarters full. 0 or 100 turns the priorities off. |
| `CCB_LIMIT_ASN_SHARE` | | 25 | Per cent of a class's pending cap and byte cap one ASN key's unknown sources may hold. 0 turns the per-ASN budgets off. |
| `CCB_LIMIT_HTTPS_SESSIONS` | class | 64 | HTTPS carrier sessions a source in the unknown tier may hold at most, and a known one at least under pressure. 0 turns the per-source HTTPS allowances off. |
| `CCB_TRUST_FILE` | | `$(SPOOL)/htc-ccb-trust.json` | Where known blocks are kept. |

## Registrations and requests in the audit journal

With `CCB_AUDIT_LOG` set, `CCB_AUDIT_REGISTRATIONS = true` records each
`CCB_REGISTER`, and `CCB_AUDIT_REQUESTS = true` each `CCB_REQUEST`,
`CCB_PROXY_CONNECT` and relay hop forwarded down this broker's upstream
registration: one record when the broker answers or refuses it. Both default
to `false`. `CCB_AUDIT_JOB_FLOWS`, `true` by default, records jobs' flows
alone: at an exit each `CCB_PROXY_CONNECT` that opens one, and on the jobs'
host each flow its VPN carries. A reconfig applies them from the next
registration or request.

A job's flow, or job proxy stream, recorded at the broker that dials its
destination (the exit, or a broker with no next hop) has a second record when
it closes, `app.ccb.flow`, under the same knob as its `app.ccb.request`. The
two share a `FlowID`. A flow refused, or that never opened, has no
`app.ccb.flow` record. So that broker writes two records for each flow that
opens.

A command refused in the security handshake, by the `ALLOW_`/`DENY_` policy,
is never dispatched and has no record here; cedar's `authz.denied` record
covers it. So do `handshake.failed` for a connection that never sent a
command, and the lockout records for a source refused at accept.

| `Type` | Fields |
|---|---|
| `app.ccb.register` | `Subject`: the ccbid assigned. `Actor`: the identity the registrant authenticated as, empty if it did not. `Peer`: its address. `Reason` on success: `new` or `reconnect`. `Details`: `Name` (the name it registered under), `Contact` (the contact handed out), `ClaimedCCBID` (the prior contact it asked to keep), `ReconnectRefused` (why it did not keep it: `unknown_ccbid`, `no_cookie`, `cookie_mismatch`, `peer_ip_mismatch`, `bad_ccbid`), `Carrier`, `Authenticated`, `AuthMethod`. |
| `app.ccb.request` | `Subject`: the ccbid asked for, as sent; for `CCB_PROXY_CONNECT` the address to dial, for a relay hop the next ccbid on its route, for a job's flow its destination. `Target`: the name the target registered under. `Actor`, `Peer`: as above; for a relay hop `Peer` is the broker that forwarded it. `Details`: `Op` (`CCB_REQUEST`, `CCB_PROXY_CONNECT`, `inbound_relay`, `job_flow`), `Mode` (`standard` or `proxy`), `Name` (the name the requester gave), `ReturnAddress`, `StreamingRequired`, `Route`, `CCBID` (the target's ccbid once resolved), `CarrierHop`, `TargetCarrier`, `Transport` (`direct` or `next_hop`), `OriginalRequester` and `PriorHop` (relay hops), `Authenticated`, `AuthMethod`. For a job's flow at the broker that dials it: `DestinationAddress` (the address connected to, or refused; an IPv4-mapped or NAT64 address as its IPv4 one), `DestinationASNs` (its origin AS numbers, when a prefix-to-AS table is loaded and lists it), `DestinationOrg` (their holders, when the AS organizations file names them, as `AS64496 Example Networks (US)`), `FlowID` (when the flow opened). |
| `app.ccb.flow` | A job's flow closed. `Subject`, `Actor`, `Peer`, `Details.Op`, `Name`, `Authenticated`, `AuthMethod` and the `Destination` fields: as its `app.ccb.request`. `Details`: `FlowID`, `BytesToTarget`, `BytesToRequester`, `Duration` (seconds). `Outcome`: `success` for a clean close, `failure` otherwise, with the reason in `Error`. `Reason`: `eof`, `cut` (an end was reset or lost, or the flow was ended), `error` (a copy failed), `half_open` (nothing moved for long with one direction open), `drain_timeout`. |

| `Outcome` | `Reason` |
|---|---|
| `success` | none for a request; `new` or `reconnect` for a registration. |
| `denied` | `not_authorized`: refused by the broker's `Authorizer` after dispatch, on a host serving the CCB commands without a policy of its own. `limited`: a rate limit or cap, named in `Details.Limit`, `Details.LimitScope` and `Details.Class`. |
| `failure` | `no_target` (no daemon registered under the ccbid), `forward_failed` (the target's registration connection failed), `target_failed` (the target could not connect back), `timeout`, `unreachable` (an outbound target or next hop), `not_ready` (an inside broker with no tunnel contact yet), `cancelled` (shutdown), `error`. Malformed: `unreadable_ad`, `missing_claim_id`, `bad_ccbid`, `missing_return_address`, `missing_target_address`, `duplicate_connect_id`, `bad_route`. |

Strings a peer chose are recorded up to 256 bytes. No record holds a request's
connect id or a registration's reconnect cookie.

These are application records: high priority, and not rate limited by the
journal. Each follows a connection the connection rate limits
(`CCB_LIMIT_CONNECT_RATE` and its class and broker-wide forms) admitted. If
records arrive faster than the journal writes them, its queue fills: it
samples low-priority records first, then drops incoming ones, and writes the
counts by type in an `audit.dropped` record.

## Knob reference

Knobs marked *class* can also be set per class as
`CCB_LIMIT_<CLASS>_<rest>`, for example `CCB_LIMIT_OFFSITE_REQUEST_RATE`. A
class name must not make a knob name ambiguous: a class called `TARGET` would
read `CCB_LIMIT_TARGET_REQUEST_RATE` as its own, so htc-ccb refuses it.
`DEFAULT`, `PROBE`, `AUTH`, `BAN` and `VOUCH` are reserved.

| Knob | Scope | Meaning |
|---|---|---|
| `CCB_LIMIT_ENABLE` | | `false` turns every limit off. Default `true`. |
| `CCB_LIMIT_CLASSES` | | Network class names, letters, digits and `_`. |
| `CCB_LIMIT_<CLASS>_NETWORKS` | | The class's networks: CIDRs or single addresses. Each class needs this, `_ASNS`, or both. |
| `CCB_LIMIT_<CLASS>_ASNS` | | The class's origin AS numbers, `AS64496` or `64496`. An AS may be in one class only. |
| `CCB_LIMIT_ASN_FILES` | | RouteViews prefix-to-AS files of your own, IPv4 and IPv6, gzip-compressed or not. `_ASNS` needs these or the download. |
| `CCB_LIMIT_ASN_DOWNLOAD` | | Download the prefix-to-AS files from CAIDA and keep them current. Default `true`, unless `CCB_LIMIT_ASN_FILES` is set or `CCB_OUTBOUND_NEXT_HOP` is. |
| `CCB_LIMIT_ASN_ORG_DOWNLOAD` | | Download CAIDA's AS Organizations file, to name ASNs' holders in log lines and in the records of jobs' flows. Default: as `CCB_LIMIT_ASN_DOWNLOAD`. |
| `CCB_LIMIT_ASN_DOWNLOAD_DIR` | | Where the downloads are kept: an absolute path. Default `$(SPOOL)/htc-ccb-asn`. |
| `CCB_LIMIT_ASN_DOWNLOAD_URL_V4`, `CCB_LIMIT_ASN_DOWNLOAD_URL_V6` | | The prefix-to-AS dataset directories. Default CAIDA's `routeviews-prefix2as` and `routeviews6-prefix2as`. |
| `CCB_LIMIT_ASN_ORG_DOWNLOAD_URL` | | The AS Organizations dataset directory. Default CAIDA's `as-organizations`. |
| `CCB_LIMIT_ASN_DOWNLOAD_INTERVAL` | | Seconds between checks for new prefix-to-AS files. Default 86400; at least 3600. |
| `CCB_LIMIT_ASN_ORG_DOWNLOAD_INTERVAL` | | Seconds between checks for a new AS Organizations file. Default 604800; at least 3600. |
| `CCB_LIMIT_CONNECT_RATE`, `_BURST` | class | New connections per source. |
| `CCB_LIMIT_CONNECT_CLASS_RATE`, `_BURST` | class | New connections, whole class. |
| `CCB_LIMIT_CONNECT_TOTAL_RATE`, `_BURST` | | New connections, broker-wide. |
| `CCB_LIMIT_MAX_PENDING` | class | Connections per source still in their handshake. Default 256. |
| `CCB_LIMIT_MAX_PENDING_CLASS` | class | The same, whole class. Carrier pipes and streams over them do not count. Default 3072. |
| `CCB_LIMIT_MAX_PENDING_PIPES` | class | Carrier pipes per source not yet authorized. Default 1024. |
| `CCB_LIMIT_PIPE_CHURN_RATE`, `_BURST` | class | Carrier pipes per source that close soon after opening, before they are authorized. Default 50/s, burst 2000. |
| `CCB_LIMIT_MAX_PENDING_BYTES` | class | Bytes held for one source's pending connections and pipes. Takes `K`, `M`, `G`. Default 128M. |
| `CCB_LIMIT_MAX_PENDING_BYTES_CLASS` | class | The same, whole class. Default 384M. |
| `CCB_LIMIT_MAX_PENDING_BYTES_TOTAL` | | The same, broker-wide. Default 512M. |
| `CCB_LIMIT_HTTPS_SESSIONS` | class | HTTPS carrier sessions per source, as an allowance. Default 64. See [HTTPS carrier sessions per source](#https-carrier-sessions-per-source). |
| `CCB_LIMIT_UNKNOWN_SHARE`, `CCB_LIMIT_ASN_SHARE` | | See [Automatic admission priorities](#knobs). |
| `CCB_LIMIT_REGISTER_RATE`, `_BURST` | class | CCB_REGISTER per source. |
| `CCB_LIMIT_REGISTER_CLASS_RATE`, `_BURST` | class | CCB_REGISTER, whole class. |
| `CCB_LIMIT_REGISTER_TOTAL_RATE`, `_BURST` | | CCB_REGISTER, broker-wide. |
| `CCB_LIMIT_MAX_REGISTRATIONS` | class | Daemons registered at once per source. |
| `CCB_LIMIT_MAX_REGISTRATIONS_CLASS` | class | Daemons registered at once, whole class. |
| `CCB_LIMIT_MAX_REGISTRATIONS_TOTAL` | | Daemons registered at once, broker-wide. |
| `CCB_LIMIT_REQUEST_RATE`, `_BURST` | class | CCB_REQUEST per source. |
| `CCB_LIMIT_REQUEST_CLASS_RATE`, `_BURST` | class | CCB_REQUEST, whole class. |
| `CCB_LIMIT_REQUEST_TOTAL_RATE`, `_BURST` | | CCB_REQUEST, broker-wide. |
| `CCB_LIMIT_PROXY_CONNECT_RATE`, `_BURST` | class | Outbound proxy requests per source. |
| `CCB_LIMIT_PROXY_CONNECT_CLASS_RATE`, `_BURST` | class | Outbound proxy requests, whole class. |
| `CCB_LIMIT_PROXY_CONNECT_TOTAL_RATE`, `_BURST` | | Outbound proxy requests, broker-wide. |
| `CCB_LIMIT_MAX_SPLICES` | class | Relayed connections at once with an end in one source. |
| `CCB_LIMIT_MAX_SPLICES_CLASS` | class | Relayed connections at once with an end in the class. |
| `CCB_LIMIT_MAX_SPLICES_TOTAL` | | Relayed connections at once, broker-wide. Default: descriptor limit ÷ 4. |
| `CCB_LIMIT_BANDWIDTH_RATE`, `_BURST` | class | Bytes/s relayed with an end in one source. |
| `CCB_LIMIT_BANDWIDTH_CLASS_RATE`, `_BURST` | class | Bytes/s relayed with an end in the class. |
| `CCB_LIMIT_BANDWIDTH_SPLICE_RATE`, `_BURST` | class | Bytes/s for each single relay; of a relay's two ends, the lower applies. |
| `CCB_LIMIT_BANDWIDTH_TOTAL_RATE`, `_BURST` | | Bytes/s relayed, broker-wide. |
| `CCB_LIMIT_JOB_FLOW_TOTAL_RATE`, `_BURST` | | Flows opened for jobs. Default 500, burst 2000. |
| `CCB_LIMIT_MAX_JOB_FLOWS_TOTAL` | | Jobs' flows at once. Default 4096. |
| `CCB_LIMIT_JOB_BANDWIDTH_TOTAL_RATE`, `_BURST` | | Bytes/s relayed for jobs. Default: no limit but the broker-wide one. |
| `CCB_LIMIT_JOB_IDENTITY_SHARE` | | Per cent of jobs' flows, opened and at once, for those one authenticated identity sends. Default 25. 0 is no such limit. |
| `CCB_LIMIT_TARGET_REQUEST_RATE`, `_BURST` | class | Requests forwarded to one registered daemon, by the daemon's class. |
| `CCB_LIMIT_TARGET_MAX_PENDING_REQUESTS` | class | Requests one daemon may leave unanswered. |
| `CCB_LIMIT_TARGET_MESSAGE_RATE`, `_BURST` | class | Control messages read from one daemon. |
| `CCB_LIMIT_SOURCE_PREFIX_V4`, `_V6` | class | Bits of address that make one source. Default 32 and 64. |
| `CCB_LIMIT_MAX_WAIT` | | Seconds an operation over its rate may queue. Default 5. |
| `CCB_LIMIT_LOOPBACK` | | `true` limits loopback sources too. |
| `CCB_LIMIT_MAX_TRACKED_SOURCES` | | Per-source buckets kept per limit; beyond it, new sources share one bucket per class. Also the most sources scored for lockouts. Default 100000. |

Per-source buckets that have refilled are forgotten every minute, so a
broker contacted once by many addresses does not keep them all. A reconfig
refills every bucket. What sources currently hold, such as registrations and
relays, stays counted, so a lowered cap applies at once to new work without
touching what already exists.

The lockout knobs are listed under [Lockout knobs](#lockout-knobs).
