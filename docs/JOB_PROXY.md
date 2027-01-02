# A proxy for jobs, through the tunnel

A job can reach named hosts through a SOCKS5 and HTTP `CONNECT` proxy on one
loopback port of its machine. The broker on that machine (`htc-ccb`, the inside
broker) sends each connection down a tunnel of its own to the outside broker,
which resolves the name and connects if its allow-list for jobs names the
destination.

```
job -- 127.0.0.1:PORT -- parsing child -- htc-ccb == jobs' carrier == exit htc-ccb -- host:port
        (one port)       (no files,       (credentials,              (allow-list,
                          no credentials)  limits)                    resolution)
```

It is meant for jobs whose sandbox allows them one loopback TCP port and
nothing else, such as macOS Seatbelt jobs, and for programs that take
`https_proxy` or `ALL_PROXY`. Unlike [JOB_VPN.md](JOB_VPN.md) it needs no
privileges, no tun device and no Docker, and carries TCP only.

## 1. How a connection is made

1. The job wrapper (`USER_JOB_WRAPPER`, running as the slot's account outside
   the job's sandbox, and the job's parent) makes a random 256-bit secret and
   registers it with the local broker: CEDAR command `CCB_JOB_PROXY_REGISTER`
   (70001, in HTCondor's retired `PW_BASE` block, which no HTCondor command
   uses) on the broker's shared-port endpoint, authenticated with `FS`, which
   proves the caller's local account. FS makes its marker in
   `CCB_JOB_PROXY_FS_DIR`, which the broker and the wrapper both read (§5). The broker negotiates
   this command with `FS` alone, whatever its other security settings say. It may send the job's `GlobalJobId`: printable ASCII without spaces, at
   most 256 bytes. It
   keeps that connection open for as long as the job runs.
2. The broker accepts it if the account may register (`CCB_JOB_PROXY_USERS`)
   and answers with the proxy's port. A secret already registered by another
   account is refused, as is a registration past the caps of §5. A secret
   keeps the `GlobalJobId` of its first registration. The secret is forgotten when its last registration
   connection closes, so a wrapper that exits or is killed revokes it, and the
   job's open connections through the proxy are reset. After a broker restart
   the wrapper registers the same secret again.
3. The wrapper starts the job with
   `ALL_PROXY=socks5h://job:SECRET@127.0.0.1:PORT` and
   `http_proxy`, `https_proxy` = `http://job:SECRET@127.0.0.1:PORT`, and the
   upper-case forms. The registration connection is close-on-exec: the job
   must not inherit it. The broker listens on 127.0.0.1 only.
4. The broker holds the listening socket (`127.0.0.1:CCB_JOB_PROXY_PORT`). On
   the first connection it starts a child, the same binary as
   `htc-ccb job-proxy-child`, and passes it the listening socket and one end of a
   socket pair. The child accepts connections and parses them; the broker does
   not.
5. The child tells SOCKS5 from HTTP by the first byte (`0x05`). SOCKS5: the
   username/password method (RFC 1929) only, `CONNECT` only; a domain name is
   passed on unresolved. `BIND` and `UDP ASSOCIATE` are refused. HTTP: `CONNECT`
   with `Proxy-Authorization: Basic`; a request for an `http://` URL is refused
   with status 405 and a message saying to use `https://` or `ALL_PROXY`. The
   password is the secret; the username is not checked. A connection has 2
   seconds to send its first byte and `CCB_JOB_PROXY_HANDSHAKE_TIMEOUT` for its
   request. The child parses up to 1024 connections at once; when full, it
   closes the oldest whose secret the broker has not accepted. Up to
   `CCB_JOB_PROXY_MAX_STREAMS_PER_JOB` connections per accepted secret are
   kept. A wrong secret is refused at once.
6. For each request the child sends the broker the secret, host and port over
   the socket pair (§4). The broker checks the secret and the limits, and opens
   a stream for `vpn+name://HOST:PORT` on the jobs' carrier. On success the
   child writes the protocol's success reply, passes the client's socket to the
   broker with any bytes it read past the request, and closes its own copy. The
   broker relays between that socket and the stream.
7. The outside broker that dials (the exit) resolves the name, checks every
   address, and connects.
8. The child exits after `CCB_JOB_PROXY_IDLE_TIMEOUT` with no connection in
   progress and none arriving. The broker starts it again on the next
   connection. Connections already handed over are not affected.

## 2. What a job can and cannot do

A job holding its secret can open TCP connections to the destinations the
exit allows, within the limits of §5: those its
`CCB_JOB_PROXY_TARGET_ALLOWLIST` names, or, without that list, what the exit
allows the jobs' VPN traffic ([JOB_VPN.md](JOB_VPN.md)). It cannot:

- **register a secret.** The registration command is on the broker's
  shared-port endpoint, which a sandbox that allows one loopback port does not
  reach, and needs `FS` authentication as an allowed account.
- **keep a credential after its wrapper ends.** The secret lives as long as the
  registration connection; closing it, or killing the wrapper, revokes it and
  resets the job's connections.

On a machine that does not sandbox its jobs, a job runs as the account that
registered its secret and knows the secret: it can register that secret again,
or one of its own, and keep it after its wrapper ends, within the caps of §5.
- **use another job's secret** without being given it. Secrets are compared in
  constant time, looked up by their SHA-256, and never logged. A wrong secret
  is refused at once; past `CCB_JOB_PROXY_AUTH_FAILURE_RATE` the broker logs a
  warning.
- **use a secret from another account.** The broker finds the local account
  that owns each client's connection, with `sock_diag` on Linux and the
  `net.inet.tcp.pcblist_n` sysctl on macOS, and accepts a request only if it is
  the account that registered the secret. It looks again, on the socket itself,
  when the child hands the client over. Only an established connection has an
  owner, and a connection of root's is refused. A refusal counts as a failed
  attempt and is logged without the secret. Where the owner cannot be found, the
  broker refuses unless `CCB_JOB_PROXY_SKIP_OWNER_CHECK = true`.
- **reach the broker's credentials through a parsing fault.** Parsing happens
  in the child, which holds no credentials, has no environment from the broker,
  runs with real, effective and saved ids of an unprivileged account
  (`CCB_JOB_PROXY_USER`), and before it reads any input gives up all file access
  and outgoing connections. On Linux amd64 and arm64 a seccomp allowlist
  admits only the calls the child needs: reading and writing descriptors it
  holds, `accept4` on its listener, `recvmsg`, memory, signals, timers and
  futexes, and threads. It refuses every call that names a path (`open`,
  `openat`, `openat2`, `creat`, the `stat` family), `execve`, `socket`,
  `connect` and `bind`; unlisted calls fail with `ENOSYS`. Of the calls it
  admits, it refuses with `EPERM` `sendto` with an address or `MSG_FASTOPEN`,
  `sendmsg` with `MSG_FASTOPEN`, `fcntl` but for `F_GETFD`, `F_SETFD`,
  `F_GETFL`, `F_DUPFD_CLOEXEC` and `F_SETFL` without `O_ASYNC` (so no
  `F_SETOWN`, `F_SETOWN_EX` or `F_SETSIG`), `setsockopt` but for
  `TCP_NODELAY`, `SO_KEEPALIVE`, `TCP_KEEPIDLE`, `TCP_KEEPINTVL` and
  `TCP_KEEPCNT` (so no `TCP_FASTOPEN_CONNECT`), `shutdown` other than
  `SHUT_WR`, `kill` and `tgkill` to other processes, `clone` of a process or
  with a `CLONE_NEW*` flag, and `prlimit64` on another process or to set a
  limit. `prctl` fails with `EINVAL`, as for an option the kernel does not
  have. Where the kernel has Landlock, it adds a layer that also
  keeps the child from tracing the broker. On macOS `sandbox_init` applies a
  deny-all profile. A
  broker not run as root cannot clear its supplementary groups; the child keeps
  them and logs a warning. The broker
  checks each frame the child sends (§4), and that a socket handed over is a TCP
  connection to the proxy's port from the loopback address its request named.
- **reach a destination the exit does not allow.** The exit refuses what the
  allow-list, if set, does not name, and, after resolving a name, loopback,
  link-local, multicast, cloud metadata and the exit's own addresses, those on
  `CCB_VPN_TARGET_DENYLIST`, and ports on `CCB_VPN_BLOCKED_PORTS`. Without an
  allow-list, the exit applies `CCB_VPN_TARGET_ALLOWLIST`, or allows every
  public address when that is unset, as for VPN traffic. It dials the
  address it checked. `CCB_OUTBOUND_TARGET_ALLOWLIST`, what daemons may reach, is
  not consulted for job streams.
- **delay the daemons' traffic.** Job streams take a carrier session of their
  own (§3), so a job filling the link cannot hold up the keepalives of the
  session that carries the startd's registration and the collector relay.

The child sees every secret in transit, as it parses the requests. A child
subverted through a parsing fault can learn the secrets of the jobs that use
the proxy while it runs, but cannot use them from another account. It can
send a job's connection to another destination that job is allowed; TLS end
to end protects what the job sends.

Out of scope: an administrator of the execute machine can read every secret
and every byte. A job may use the destinations it is allowed for anything, as
the exit sees them; the exit's journal records which job it was. Where
confinement is not available the child runs unconfined only if
`CCB_JOB_PROXY_REQUIRE_CONFINEMENT = false`.

## 3. The jobs' carrier

Job streams never share the daemons' carrier session. The broker opens a second
session to the next hop when the first job stream needs one, and closes it after
`CCB_JOB_PROXY_TUNNEL_IDLE_TIMEOUT` without streams. It is the same kind as the
broker's carrier (WebSocket, WebTransport, HTTPS and its fallback, `tcp://`).
`cmd:`, `stdio:`, `ssh://` and `fs:` carriers cannot be opened twice; job streams
then share the one session, and the broker logs a warning. A `host:port` next
hop is a new connection per stream.

Today one yamux session carries everything, and yamux's write timeout equals the
keepalive, so a saturated uplink can close the whole tunnel and with it the
startd's registration. A second session keeps that from happening. Two
WebSockets, one for jobs, measured as low a delay under load as WebTransport or
lower, at about half the CPU ([TRANSPORTS.md §3.4](TRANSPORTS.md#34-the-webtransport-carrier-transportwtcarrier)):
webtransport-go does not expose quic-go's stream priorities. WebTransport still
keeps one stream's lost packet from holding up the others within a session, and
is a fine choice for the jobs' carrier.

`CCB_JOB_PROXY_NEXT_HOP` sends job streams to a different next hop (a different
exit) than the daemons' traffic, with its own carrier, or a TCP connection per
stream for a sinful. Unset, they go to the broker's next hops,
`CCB_OUTBOUND_NEXT_HOP`. A broker with no next hop is its own exit.

With `CCB_VPN_OWN_TUNNEL = true`, [JOB_VPN.md](JOB_VPN.md)'s flows use the same
jobs' carrier.

## 4. Between the child and the broker

A `SOCK_STREAM` Unix socket pair. Each frame is:

```
length  uint16, big-endian: 1 + the body's length, at most 8192
type    uint8
body
```

Strings in a body are a `uint8` length and that many bytes. Integers are
big-endian. A client is the client's address as the child saw it: a `uint8`
length (4 or 16), a loopback address, and a port `uint16` (not 0).

| Type | Direction | Body |
|---|---|---|
| `0x01` check | child to broker | id `uint32`, secret (1–255 bytes), client |
| `0x02` connect | child to broker | id `uint32`, protocol `uint8` (1 SOCKS5, 2 HTTP), secret, host (1–255 bytes), port `uint16` (not 0), client |
| `0x03` handoff | child to broker | id `uint32`, then the bytes read past the request (at most 4096). The client's socket rides with it as `SCM_RIGHTS` |
| `0x04` abandon | child to broker | id `uint32`: the client left between a successful connect and its handoff |
| `0x81` result | broker to child | id `uint32`, code `uint8` |

Codes: 0 done, 1 bad credential, 2 not allowed, 3 unreachable, 4 limit reached,
5 failed. The child maps them to SOCKS5 replies (`0x00`, RFC 1929 failure,
`0x02`, `0x04`, `0x01`, `0x01`) and HTTP statuses (200, 407, 403, 502, 429,
502).

The child picks ids; an id is in use from its check or connect to its result,
or for a connect that succeeded, to its handoff or abandon. A host is an IP
address or a name of letters, digits, `-`, `_` and `.`. The broker ends the
child on any frame that breaks these rules, on a handoff without a socket, or on
a socket that is not a TCP connection to the proxy's port from a loopback
address, or from another address than the request named. A socket handed
over whose client has already closed it is closed, and the child kept, as is
one whose owner is not the account that registered the secret. A connect that succeeded and is not handed over within
`CCB_JOB_PROXY_HANDSHAKE_TIMEOUT` is reset. The broker ends a child that has
not read its results for `CCB_JOB_PROXY_HANDSHAKE_TIMEOUT`; past 4096 requests
in progress it answers "limited".

## 5. Configuration

On the jobs' machine:

| Knob | Meaning |
|---|---|
| `CCB_JOB_PROXY_PORT` | the loopback port of the proxy. Unset, the default, turns all of this off |
| `CCB_JOB_PROXY_USERS` | the accounts that may register: names, or `*` for every account but root. Unset, the accounts `DEDICATED_EXECUTE_ACCOUNT_REGEXP` matches and those named by `SLOT<N>_USER` |
| `CCB_JOB_PROXY_NEXT_HOP` | one next hop for job streams: a sinful, or a `wss://`, `ws://`, `wts://`, `https://`, `http://` or `tcp://` carrier. Unset, the broker's own next hops |
| `CCB_JOB_PROXY_USER` | the account the parsing child runs as. Unset, `nobody` when the broker's real or effective user is root, otherwise the broker's own. Where jobs run as `nobody`, set it to an account of its own: a job running as the child's user can signal it |
| `CCB_JOB_PROXY_REQUIRE_CONFINEMENT` | refuse to run the child without the seccomp allowlist on Linux or Seatbelt on macOS (`true`) |
| `CCB_JOB_PROXY_IDLE_TIMEOUT` | seconds the child stays with nothing to do (60) |
| `CCB_JOB_PROXY_TUNNEL_IDLE_TIMEOUT` | seconds the jobs' carrier stays without streams (120) |
| `CCB_JOB_PROXY_HANDSHAKE_TIMEOUT` | seconds a client has to finish its request, and the broker to be handed a socket after a connect (10) |
| `CCB_JOB_PROXY_MAX_STREAMS_PER_JOB` | connections of one secret at once (64) |
| `CCB_JOB_PROXY_MAX_STREAMS` | connections of all jobs at once (1024) |
| `CCB_JOB_PROXY_MAX_REGISTRATIONS_PER_ACCOUNT` | registrations one account holds at once (64) |
| `CCB_JOB_PROXY_MAX_REGISTRATIONS` | registrations of all accounts at once (1024) |
| `CCB_JOB_PROXY_SKIP_OWNER_CHECK` | accept clients whatever account owns their connection (`false`). Needed where the broker cannot find a connection's owner: platforms other than Linux and macOS |
| `CCB_JOB_PROXY_FS_DIR` | the directory `FS` authentication of a registration makes its marker in. Unset, `FS_LOCAL_DIR`, else `$(LOCAL_DIR)/job_proxy_fs`. The broker makes it world-writable with the sticky bit. It must not be a symlink; it and its parent must be owned by root or the broker's user, and the parent may be writable by group or others only with the sticky bit. It must not be under a `MOUNT_UNDER_SCRATCH` entry: the wrapper must see it as the broker does |
| `CCB_JOB_PROXY_BANDWIDTH_PER_JOB` | bytes per second of one secret, both directions together (no limit) |
| `CCB_JOB_PROXY_BANDWIDTH_TOTAL` | the same for all jobs (no limit) |
| `CCB_JOB_PROXY_AUTH_FAILURE_RATE`, `CCB_JOB_PROXY_AUTH_FAILURE_BURST` | refused secrets per second (5, burst 20) past which a warning is logged |

`DEDICATED_EXECUTE_ACCOUNT_REGEXP` and `SLOT<N>_USER` are the default because
they name the accounts HTCondor runs jobs as on that machine, and so the
accounts job wrappers run as; the daemons' accounts are not among them. Root
may never register, nor any account with user id 0. A machine that runs jobs as their owners
(`STARTER_ALLOW_RUNAS_OWNER`) or as `nobody` sets `CCB_JOB_PROXY_USERS`; the
broker logs a warning when no account may register. `CCB_LIMIT_JOB_*` ([RATE_LIMITS.md](RATE_LIMITS.md#jobs-flows))
applies to job streams as to the VPN's flows.

On the exit, which has `CCB_OUTBOUND_PROXY = true` (it does not need
`CCB_VPN_EXIT`):

| Knob | Meaning |
|---|---|
| `CCB_JOB_PROXY_EXIT` | carry job streams (`false`). Setting `CCB_JOB_PROXY_TARGET_ALLOWLIST` without it is an error; setting `CCB_JOB_PROXY_MAX_STREAMS_PER_PIPE` or `CCB_JOB_PROXY_WILDCARD_PRIVATE` without it logs a warning |
| `CCB_JOB_PROXY_TARGET_ALLOWLIST` | where job streams may go, as `HOST:PORT` entries. Unset or blank, what `CCB_VPN_TARGET_ALLOWLIST` allows, or every public address when that is unset. A value with no entry, such as `,`, is an error |
| `CCB_JOB_PROXY_MAX_STREAMS_PER_PIPE` | job streams at once over one carrier pipe, or from one sender over TCP (1024) |
| `CCB_JOB_PROXY_WILDCARD_PRIVATE` | let `*.DOMAIN` entries reach addresses that are not public (`false`) |
| `CCB_VPN_ALLOW`, `CCB_VPN_DENY` | which brokers may send jobs' traffic ([JOB_VPN.md §1](JOB_VPN.md#1-the-exit)) |
| `CCB_VPN_TARGET_DENYLIST`, `CCB_VPN_BLOCKED_PORTS` | addresses and ports no job may reach, as for the VPN |

An allow-list entry's host is a name (`api.example.org`), a name under a domain
(`*.example.org`, which does not match `example.org`), an address or a CIDR
block (`192.0.2.10`, `[2001:db8::/32]`); its port is a number or `*`:

```
CCB_JOB_PROXY_EXIT = true
CCB_JOB_PROXY_TARGET_ALLOWLIST = api.example.org:443, *.hf.example.org:443, 192.0.2.0/24:8000
```

The exit resolves a name as absolute: no search domain is tried. An exact name
entry allows what the name resolves to, private addresses included. A
`*.DOMAIN` entry allows only public addresses, unless an address entry also
allows the address or `CCB_JOB_PROXY_WILDCARD_PRIVATE` is true. An
address entry allows a private address only if the entry lies within a private
range, and one of the exit's own addresses only if the entry is exactly that
address. A job that asks for an address matches address entries only.

The exit tells job streams from daemons' by their `vpn+` target and records
the job, as `job GLOBALJOBID (ACCOUNT)` or `job of ACCOUNT` when the wrapper
sent no `GlobalJobId`, as the request's name in its audit journal
(`CCB_AUDIT_JOB_FLOWS`) and debug log. Its `app.ccb.request` record has the
address the name resolved to and was connected to, or the one refused
(`DestinationAddress`), with its origin AS numbers and their holders
(`DestinationASNs`, `DestinationOrg`) when the exit has the AS data. An
`app.ccb.flow` record with the same `FlowID` follows when the stream closes,
with the bytes each way, the duration and why it ended
([RATE_LIMITS.md](RATE_LIMITS.md#registrations-and-requests-in-the-audit-journal)).
An exit that predates the proxy refuses `vpn+name://` targets.

## 6. For wrapper authors

`github.com/bbockelm/golang-ccb/jobproxy/registration` registers, holds the
connection, registers again after a drop, and builds the environment:

```go
reg, err := registration.Register(ctx, registration.Config{
	Broker:      brokerAddr, // the local broker's sinful, with ?sock= for shared port
	GlobalJobID: jobID,
})
if err != nil { ... }
defer reg.Close()
cmd.Env = append(cmd.Env, reg.Env()...)
```

Its connection is close-on-exec; the wrapper must not pass it to the job some
other way. `Config.ProxyHost` changes the host the environment names
(`127.0.0.1` by default). `Config.FSDir`, empty by default, is read from the
host's HTCondor configuration as the broker reads it
(`registration.FSDir`).

Register through the broker's shared-port endpoint (`?sock=` in its sinful):
its socket is in a directory only HTCondor may write to. The package also
takes a plain `host:port`; there, a process that holds the port while the
broker is down receives the secret.

## 7. Platforms

The proxy runs where the child can be handed a socket: Linux and macOS, and
other Unix systems without confinement. On Linux amd64 and arm64 the seccomp
allowlist and the separate account confine the child from Linux 3.17, RHEL 8
and 9 included. Landlock adds a layer where the kernel has it (Linux 5.13 and
later, with `landlock` in `lsm=`); the log line names the layers applied, for
example `seccomp allowlist + landlock (ABI 8)`. On other Linux architectures
there is no filter, so the child does not start unless
`CCB_JOB_PROXY_REQUIRE_CONFINEMENT = false`. On Windows the proxy is not
available.
