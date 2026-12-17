# CCB tunneling: pluggable carriers (non-TCP transports)

CCB tunneling (see the C++ tree's `CCB_TUNNELING_DESIGN.md`) routes all of a
restricted node's traffic through an **inside CCB → outside CCB** pair. The
default inside↔outside link is TCP. This document describes the alternative
*carriers* for that one link, so a site that forbids outbound TCP entirely (or
throttles live socket counts to ~1) can still tunnel:

1. **WebSocket** — a single long-lived TCP connection to an HTTPS port on the
   outside CCB, token-authenticated, optionally through a site HTTP proxy. (§3.)
   Where something in the path will not pass a WebSocket upgrade, the **HTTPS
   request/response carrier** reaches the same port with ordinary POSTs.
   (§3.3.) Where UDP gets through, the **WebTransport carrier** gives each
   connection its own QUIC stream. (§3.4.)
2. **Filesystem tunnel** — no sockets at all between the brokers: they rendezvous
   through a shared (NFS-like) directory. (§4. The fun one.)
3. **Command and stdio** — the pipe is a child process's stdin and stdout, so the
   transport is whatever the operator runs: `ssh`, `kubectl exec`, a site gateway
   wrapper. (§5.)
4. **Raw TCP pipes** — where a relayed carrier lands. (§5.4.)
5. **Embedded SSH** — the broker speaks SSH itself, which is what lets it stage
   its own binary on a host that has nothing, and route a login that needs a
   person to one. (§6.)

Only the inside↔outside link changes. The outside CCB still faces the pool over
normal TCP CEDAR; clients reaching a tunneled EP are unchanged. End-to-end CEDAR
is preserved throughout — carriers move opaque bytes and never hold the keys.

---

## 1. The seam

Everything the inside CCB does to the outside CCB funnels through cedar's
`dialBroker(ctx, addr, name) (*stream.Stream, error)`:

- the **persistent upstream registration** (`ccb.Listener` → `dialBroker`), over
  which forwarded inbound reverse-connects arrive; and
- each **outbound proxy** (`ccb.OutboundConnect` → `dialBrokerAuthCmd` →
  `dialBroker`), one dial per `CCB_PROXY_CONNECT`.

The outside CCB, symmetrically, just serves its cedar command loop on a
`net.Listener` (`srv.Serve(ctx, ln)`) — it already accepts *any* listener.

So a carrier is exactly a **point-to-point, connection-oriented transport that
looks like TCP `Dial`/`Listen`**:

```
inside CCB (client)                         outside CCB (server)
  fstun.Dial(cfg) ──── one byte-pipe ────── fstun.Listen(cfg).Accept()
       │                                              │
  yamux.Client(pipe)                          yamux.Server(pipe)
       │                                              │
  session.Open()  ── stream (a "dial") ──►  session.Accept() ─► srv.Serve(conn)
  session.Open()  ── stream ─────────────►  session.Accept() ─► srv.Serve(conn)
        ...
```

**yamux** ([hashicorp/yamux](https://github.com/hashicorp/yamux)) multiplexes the
many logical connections (the registration stream + one per proxy-connect) over
the *single* carrier byte-pipe. This is what lets the whole node live on one TCP
connection (WebSocket) or zero (filesystem). yamux gives us stream framing, flow
control per stream, and keepalives for free; the carrier only has to deliver one
reliable, ordered, bidirectional byte stream.

### Wiring (both carriers share this)

- **cedar** (small, carrier-agnostic addition): an optional dialer hook on
  `ccb.ListenerConfig` and `ccb.OutboundOptions`:
  `Dial func(ctx, brokerAddr string) (net.Conn, error)`. When set, `dialBroker`
  uses it instead of TCP/shared-port; when nil, behaviour is unchanged. The inside
  CCB sets this to `func(...) { return yamuxSession.Open() }`.
- **htc-ccb** (outside CCB): when configured with a carrier, build the carrier
  `net.Listener`, wrap each accepted byte-pipe in a `yamux.Server`, and run a
  goroutine that `Accept()`s streams and hands each to `srv.Serve` — identical to
  the TCP accept loop.

The carrier is selected by the scheme of the broker address, and the **role** by
which knob that address appears in — `CCB_OUTBOUND_NEXT_HOP` (and
`Upstream.BrokerAddr`) for the inside broker, `CCB_CARRIER_LISTEN` for the
outside one. A bare `host:port` is not a carrier and keeps the default TCP path.
`CCB_OUTBOUND_NEXT_HOP` (and `Upstream.BrokerAddrs`) may list several
addresses; each gets its own carrier and registration (ADMIN_TUNNELING.md §4.2).

| Address | Carrier | |
|---|---|---|
| `fs:/gpfs/ccb/outbound` | filesystem rendezvous | §4 |
| `wss://cm.example.org/ccb/tunnel` | WebSocket over TLS | §3 |
| `ws://cm.example.org/ccb/tunnel` | WebSocket, plaintext (test/dev) | §3 |
| `https://cm.example.org/ccb/tunnel` | HTTPS request/response | §3.3 |
| `http://cm.example.org/ccb/tunnel` | the same, plaintext (test/dev, or a forward proxy with no `CONNECT`) | §3.3 |
| `tcp://host:9700` | raw carrier pipe over TCP | §5.4 |
| `cmd:ssh bastion htc-ccb -carrier-stdio` | the command's stdin/stdout | §5 |
| `stdio:` | this process's own stdin/stdout | §5.3 |
| `ssh://[user@]host[:port]` | an SSH session the broker opens itself | §6 |

Obtaining a pipe and playing a role are separate choices (§5.5): a `cmd:` carrier
in `CCB_CARRIER_LISTEN` lets the **outside** broker reach into a network it
cannot dial into, and the broker it starts there plays the inside role over the
same pipe.

---

## 2. Common carrier contract

A carrier provides:

```go
// Acceptor side (outside CCB).
type Listener interface {
    Accept() (net.Conn, error) // one byte-pipe per inside CCB
    Close() error
    Addr() net.Addr
}
// Initiator side (inside CCB).
func Dial(ctx, cfg) (net.Conn, error) // one byte-pipe to the outside CCB
```

The returned `net.Conn` must be a reliable, ordered, full-duplex byte stream with
a clean `Close`. yamux is layered on top by the caller. The carrier need not
multiplex — that is yamux's job — so a carrier is "just" one good pipe.

Deadlines are expected but not required. Nothing in the stack sets one on the
pipe: yamux implements deadlines on its own streams, which is where the CEDAR
command loop runs, and never touches the underlying conn. A carrier whose
descriptors cannot take a deadline — an inherited stdin that could not be made
non-blocking (§5.3) — is therefore fully functional.

Since §5, a carrier is reached through `carrier.PipeSource` rather than directly,
which is what lets either role dial or accept (§5.5). `Dial`/`Listen` above are
still how each transport is written; the source is the thin wrapper that says
which one this broker uses.

---

## 3. Carrier A — WebSocket carrier (`transport/wscarrier`, implemented)

Goal: collapse the node to **one** outbound TCP connection to a public HTTPS
endpoint, which many networks permit even when arbitrary outbound TCP is blocked.
Because the inside CCB opens exactly one WebSocket and yamux-muxes everything over
it, one connection already carries the node's entire CCB footprint — so a plain
HTTP/1.1 `Upgrade` suffices; an HTTP/2-only path is served by the HTTPS carrier (§3.3),
not a requirement.

- **Server** (`wscarrier.Listen`): the outside CCB serves an HTTP(S) endpoint
  (`wss://host:port/ccb/tunnel`) on a port distinct from its CEDAR port. Each
  authenticated WebSocket upgrade becomes one carrier byte-pipe (`websocket.NetConn`
  over binary messages), presented via a `net.Listener` so `carrier.MuxListener`
  and the cedar command loop run over it unchanged.
- **Client** (`wscarrier.Dial`): the inside CCB dials the URL with a bearer token,
  holds the socket open, and `carrier.MuxDialer` runs a yamux client over it;
  `Open()` per `dialBroker`. Selected by a `ws://`/`wss://` scheme on
  `Upstream.BrokerAddr` / `OutboundNextHop`.
- **Auth**: selected by `CCB_CARRIER_AUTH` (`token`, the default, or `none`).
  See [CARRIER_AUTH.md](CARRIER_AUTH.md) for the threat model and the evidence
  behind the two modes.

  With `none` the upgrade carries no credential in either direction, and the
  peer's identity comes from the CEDAR handshake on its first command — which
  never puts a credential on the wire, because CEDAR's TOKEN method transmits
  only `header.payload` and keeps the JWT signature as the AKEP2 shared secret.
  That is the identity every authorization decision already used: the identity
  the upgrade verified was computed and discarded. The mode exists because a
  TLS-intercepting proxy reads the `Authorization` header in plaintext, and an
  IDTOKEN there is a reusable pool credential in the proxy's hands.

  Two consequences of removing the upgrade check, both covered by §6 and §8.4
  of CARRIER_AUTH.md: the endpoint is open, so the accept path carries explicit
  limits (`CCB_CARRIER_MAX_SESSIONS`, `CCB_CARRIER_MAX_PER_SOURCE`,
  `CCB_CARRIER_MAX_UNAUTHORIZED_PER_SOURCE`, `CCB_CARRIER_PIPE_PROBATION`,
  `CCB_CARRIER_PIPE_FIRST_BYTES`, `CCB_CARRIER_MAX_UNAUTHORIZED_STREAMS`,
  the broker's per-source rate limits and
  lockouts as RATE_LIMITS.md "Carrier pipes" describes, plus HTTP read
  timeouts that apply in both modes); and a credential that is wrong now fails at `CCB_REGISTER` rather
  than at the dial, so the symptom of a misconfiguration moves from a 401 to a
  carrier that comes up but never registers.

  With `token` (the default — existing deployments are unaffected) a bearer
  token rides the `Authorization` header of the upgrade request. The transport
  is credential-agnostic — a `TokenVerifier` (server) and token string /
  `TokenSource` (client) are supplied by the CCB layer. `ccbserver` ships:
  - `DiscoverBearerToken` (client): WLCG discovery — `BEARER_TOKEN`,
    `BEARER_TOKEN_FILE`, `$XDG_RUNTIME_DIR/bt_u<uid>`, `/tmp/bt_u<uid>` — then an
    HTCondor IDTOKEN from the token directory.
  - `BearerTokenVerifier(sec)` (server): accepts **either** an HTCondor IDTOKEN
    (verified against the pool signing key via cedar `security.VerifyIDToken` —
    HKDF+HMAC over `header.payload`) **or** a SciToken, dispatching on the token.
    `IDTokenVerifier(sec)` / `SciTokenVerifier(sec)` are the single-type variants.
  - A SciToken is accepted only as an HTCondor server accepts SCITOKENS
    authentication: `sec.SciTokensMapper` must map its `issuer,subject`, its
    audience must satisfy `sec.SciTokensServerAudience`, it must be current, and
    its https issuer must publish the signing key. An issuer no mapping names is
    never contacted. With no mapper, every SciToken is refused. The identity is
    the mapped user, with the UID domain appended when it has no `@`.
  The daemon wires `BearerTokenVerifier` for a `ws(s)://` `CarrierListen`,
  reading the SciToken settings as HTCondor does: the `SCITOKENS` lines of
  `CERTIFICATE_MAPFILE` (principals are regular expressions unless
  `CERTIFICATE_MAPFILE_ASSUME_HASH_KEYS` is true; reloaded on reconfig),
  `SCITOKENS_SERVER_AUDIENCE`, `SEC_SCITOKENS_ALLOW_FOREIGN_TOKEN_TYPES` and
  `SEC_SCITOKENS_FOREIGN_TOKEN_ISSUERS`. Without a map file only IDTOKENs are
  accepted.
- **Framing**: WebSocket binary messages carry raw yamux bytes; WebSocket
  ping/pong + yamux keepalive detect a dead peer. The keepalive interval
  (`CCB_CARRIER_KEEPALIVE`, default `carrier.DefaultKeepalive` = 20s) does
  double duty: on a carrier it is also the only traffic a quiet tunnel
  produces, so it is what keeps a site proxy from reclaiming it as idle. Too
  slow fails silently -- the pipe is dropped and re-established on next use, so
  every connection still succeeds while the node spends a fresh proxy
  connection each time it goes quiet. A ping not answered within `min(10 s,
  CCB_CARRIER_KEEPALIVE)` ends the session only if nothing else came from the
  peer meanwhile. The message read limit is lifted when a
  token is required (authenticated peer; yamux bounds its own windows) and
  bounded at 1 MiB when it is not — yamux's default stream window is 256 KiB,
  so that is ample headroom while still bounding per-connection buffers —
  until the pipe's peer is authorized: a `CCB_REGISTER` or `CCB_PROXY_CONNECT`
  over it authorized at `DAEMON` or an `ADVERTISE_*` level for a peer that
  authenticated. Then it is lifted as with a token.
- **TLS**: `wss://` requires a server `CarrierTLS` and (client) `CarrierClientTLS`
  for CA roots; `ws://` is plaintext, for test/dev only.

Config knobs on the CCB `Config`: `CarrierListen` (`wss://…`), `CarrierTLS`,
`CarrierTokenVerify`, `CarrierUnauthenticated`, `CarrierMaxSessions`,
`CarrierMaxPerSource`, `CarrierPipeProbation` (server); `CarrierClientTLS`,
`CarrierToken` / `CarrierTokenSource`, `CarrierUnauthenticated`,
`CarrierProxy` (client).

A WebSocket peer has no network address of its own — `websocket.NetConn`
reports a placeholder — so host and netblock terms in `ALLOW_DAEMON` match no
carrier peer and fail closed. Carrier registrants must be admitted by an
identity term, and `peerIP` is nil for them, so reconnect IP pinning does not
apply. This is true of both auth modes.

### 3.1 Through an HTTP proxy

Many of the sites this carrier exists for permit no outbound TCP at all except
through a squid-style HTTP proxy, and only to approved destinations. The carrier
reaches such a proxy with `CONNECT`, which `http.Transport` issues only for a TLS
target -- so **a proxied carrier must be `wss://`**. A `ws://` endpoint with a
proxy configured is rejected up front rather than left to fail when the proxy
declines to relay the `Upgrade`.

| Knob | Meaning |
|---|---|
| `CCB_CARRIER_PROXY` | Proxy URL (`http://squid.site:3128`, or the bare `squid.site:3128`). Unset honours `HTTPS_PROXY` / `NO_PROXY`; the literal `none` forces a direct dial. |
| `CCB_CARRIER_PROXY_CREDENTIAL_FILE` | File holding one `user:password` line, for a proxy with `proxy_auth REQUIRED`. Re-read per dial so a rotated credential is picked up; refused if world-readable. |

**The configuration wins over the environment.** A set `CCB_CARRIER_PROXY`
overrides a site `https_proxy`, and `CCB_CARRIER_PROXY = none` overrides it with
a direct dial — which is the only way to opt out of a site proxy without editing
the daemon's environment. The environment is consulted only when the knob is
unset, and is re-read per dial rather than cached for the life of the process.
Both knobs take the usual `CCB.` / `<local-name>.` prefixes.

Note that every other `*PROXY*` setting in HTCondor names an X.509 credential.
These two are an HTTP forward proxy, and nothing else in the pool reads them.

Startup logs which of the two the setting came from
(`"CCB carrier proxy configuration" source=...`), because an operator reading a
log otherwise cannot tell a deliberate override from a site environment leaking
in, and those are corrected in different files.

Two deployment constraints are worth knowing before the first attempt, because
both present as an unexplained dial failure:

- A stock `squid.conf` carries `http_access deny CONNECT !SSL_ports` with
  `acl SSL_ports port 443`, so **the outside CCB's carrier must listen on 443**
  (its CEDAR port for the pool is separate and unaffected).
- A proxy that intercepts TLS replaces the carrier's server certificate with one
  from the site CA, so `CCB_CARRIER_CA_FILE` must carry that CA. Note that an
  intercepting proxy also sees the bearer token in the upgrade request, so such a
  deployment wants a short-lived, audience-scoped token rather than a long-lived
  pool IDTOKEN.

The route taken is logged with the carrier session (`route="via
http://squid.site:3128"` or `route=direct`) and repeated in any dial error. A
carrier that silently ignored a configured proxy and went direct is otherwise
indistinguishable from a working one -- until it runs on a node that really has
no route out.

### 3.2 Health check

A carrier dial crosses four things a site's network policy can break
independently, and "dial failed" distinguishes none of them. `Server.CheckCarrier`
walks them in order and reports each separately:

| Stage | What a failure means |
|---|---|
| `tcp-reachable` | the proxy (or, direct, the endpoint) cannot be reached at all |
| `proxy-connect` | the proxy refuses to tunnel here: destination ACL, port policy (403), or required authentication (407) |
| `tls` | the handshake failed; the reported issuer tells an intercepting proxy apart from a misconfiguration |
| `websocket-upgrade` | the far broker rejected the bearer token, or something in the path refused the upgrade |
| `session` | (HTTPS carrier) the broker did not open a session: a rejected token, or an answer from something other than the broker |
| `streaming` | (HTTPS carrier) a warning, not a failure: the path buffers responses |
| `far-broker-cedar` | the far end answered but is not the expected broker, or the two disagree on credentials |

The last stage is the one no amount of WebSocket success implies: it runs a CEDAR
handshake to the broker at the far end. A peer that completes the handshake and
then reports it has no `DC_NOP` handler counts as a pass -- identity and policy
are what the stage checks.

The broker runs the check at startup, before reporting itself ready, and logs
the report; it is never fatal, since the proxy may be transiently down and the
broker retries anyway. What protects an EP meanwhile is that an inside CCB
refuses to register one until it is tunnel-ready, rather than handing out an
address the pool cannot reach. `htc-ccb -carrier-check` prints the same
per-stage report and exits non-zero, as a diagnostic to run by hand.

An `https://` carrier runs `session` and `streaming` in place of
`websocket-upgrade`. A `wss://` carrier runs them after the upgrade, against the
same endpoint, so one run says whether the HTTPS carrier would work where the
WebSocket does not:

- The upgrade passes: the HTTPS stages are informational, and their failures are
  warnings.
- The upgrade fails in the path and `CCB_CARRIER_FALLBACK = https` is set: if the
  HTTPS stages pass, the upgrade failure is a warning.
- Otherwise the upgrade failure stands, and its advice names the HTTPS carrier
  when that would have worked.

### 3.3 The HTTPS request/response carrier (`transport/httpcarrier`)

A WebSocket needs every hop to pass `Upgrade`. Through a `CONNECT` tunnel that is
automatic, since the proxy only relays bytes. The HTTPS carrier is for the paths
where something between the node and the broker reads the HTTP and gets in the
way:

- a TLS-intercepting proxy (squid `ssl_bump`) that drops or refuses `Upgrade`;
- an ingress or CDN in front of the broker that does not pass it;
- a proxy that buffers responses until they are complete;
- a plain-HTTP forward proxy with no `CONNECT`;
- an HTTP/2-only path.

It builds the same reliable byte pipe out of ordinary POST exchanges, each a
complete request and a complete response, and yamux runs on top unchanged.

**Selecting it.** The inside broker's next hop (and upstream) is `https://` instead
of `wss://`. Nothing changes on the outside broker: the `CCB_CARRIER_LISTEN`
listener serves both. A `GET` with `Upgrade` goes to the WebSocket handler; a
`POST` to the carrier path, or to anything below it, goes to the HTTPS carrier.
Both share the port, the auth mode, the bearer token check, `CCB_CARRIER_MAX_SESSIONS`,
`CCB_CARRIER_MAX_PER_SOURCE`, the per-source admission of RATE_LIMITS.md
"Carrier pipes", pipe probation, the first-bytes deadline and the HTTP timeouts.
`CCB_CARRIER_LISTEN` may itself be spelled `https://` (or `http://`); it means the
same listener as `wss://` (or `ws://`).

```
CCB_OUTBOUND_NEXT_HOP = https://cm.example.org/ccb/tunnel
```

`http://` is plaintext, for tests and for a forward proxy with no `CONNECT`. Such
a proxy reads every request, so `http://` through a proxy is refused with
`CCB_CARRIER_AUTH = token`; use `CCB_CARRIER_AUTH = none`. CEDAR still encrypts
end to end. `CCB_CARRIER_PROXY` and `CCB_CARRIER_PROXY_CREDENTIAL_FILE` work as for
the WebSocket carrier: `https://` is reached through `CONNECT`, `http://` with
absolute-URI forward requests. The client offers HTTP/2, directly and through a
`CONNECT` tunnel.

**Shape.** The client keeps at most two requests in flight:

```
inside broker                                         outside broker
  POST /ccb/tunnel     [SYN]              ───────►  new session S
                       ◄───────  200 [SYN: S, window, max body]
  POST /ccb/tunnel/S   [POLL recvd, limit] ──────►  held up to H
                       ◄─────── 200 [HEARTBEAT, ACK, DATA@a.., ...]
  POST /ccb/tunnel/S   [ACK, DATA@b.., ...] ─────►  appended
                       ◄───────  200 [ACK]
```

- The **poll** is held by the broker until it has data for the client or the
  hold time H runs out. The client sends the next poll as soon as one returns.
- The **sender** carries the client's data and is answered at once, with an ACK.
- Downstream data travels only in poll responses.

Over HTTP/1.1 these are two connections (two `CONNECT`s through a proxy); over
HTTP/2, two streams on one.

**Wire format.** Bodies are sequences of the filesystem tunnel's frames (§4.2),
whose codec lives in `transport/frame`, plus two frame types:

| type | payload | meaning |
|---|---|---|
| `POLL` | hold time (ms), the client's received offset and receive limit, the `HEARTBEAT` interval it wants (ms); flag: buffered mode | asks for downstream data |
| `KEY` | the session's key | leads the body of every request after the `SYN` |
| `SYN` | version, window, the broker's largest request body, the session ID (with its expiry) and key | opens a session |
| `ACK` | the sender's received offset and receive limit | flow control and retransmit |

`DATA`, `FIN`, `ERROR` and `HEARTBEAT` are as in §4.3; `ROLL` is not used.
Control data is in frames, not query strings. The session ID is in the path,
`/ccb/tunnel/<id>`, which is what a load balancer can route on: 128 random bits,
then the ID's expiry, the latest its first request may arrive, in lowercase hex
exactly as issued. Each session also
has a key, 256 bits from the `SYN`'s answer that the broker derives from the ID
with a secret of its own, sent with every
later request both in the `X-HTC-CCB-Key` header and in a `KEY` frame leading the
body (for a proxy that passes only the headers it knows); a request with neither
is answered `404`, as for a session that does not exist. Without the key in the
header, the broker reads only the leading `KEY` frame before answering, whatever
the session ID. `SYN` bodies are limited to 4 KiB. The source address is not
pinned, since proxy farms send successive requests from different addresses. Every
response from the listener carries `X-HTC-CCB: 1`, which is how the client tells
the broker's own answer from an intermediary's. Responses are `200` with
`Content-Type: application/octet-stream` and `Cache-Control: no-store`; an
unknown or expired session is `404` with an `ERROR` frame.

**Reliability.** A request can fail without telling the client whether the broker
got it: a reset, a `502`, a timeout after the body went out. Byte offsets make
every request safe to repeat.

- Upstream: the client keeps unacknowledged bytes and sends from the offset the
  broker last acknowledged. The broker discards bytes it already has. One sender
  is in flight at a time.
- Downstream: each `POLL` carries the client's received offset, and the broker
  answers from it (go-back-N). A response the path lost is sent again by the next
  poll.
- A poll arriving while another is held ends the held one, which covers a client
  that gave up on a poll a proxy was still holding.
- Each direction has a window, 8 MiB (unauthenticated sessions use the same
  1 MiB buffer as a WebSocket carrier with `CCB_CARRIER_AUTH = none`, until
  their peer is authorized as the WebSocket carrier's is; then 8 MiB, which the
  broker announces in its next `ACK`, and the client follows), and
  `Write` blocks while it is full. Each
  `ACK` and `POLL` carries the receiver's limit (bytes consumed plus window); data
  past it is not sent. The window bounds the retransmit buffer on both sides.
- Transient failures are retried with backoff for 60 s before the pipe fails;
  any frame that arrives from the broker counts as progress, even in a response
  that is later cut off. A refusal from the broker (`4xx` with `X-HTC-CCB`), or
  an `ERROR` frame, fails it at once. The broker sends one in a held poll when it
  ends the session, including when its listener closes.
- `Close` still delivers buffered data and a `FIN`, for up to 5 s. The client
  keeps polling meanwhile, which is how it hears the broker's window open.
  Closing either end discards its unread data and opens its window, so the other
  end's remaining data and `FIN` are not held back; the session and its slot end
  once both `FIN`s have gone, or once the client has acknowledged everything
  before the broker's `FIN`.

**Streaming and buffered modes.** A streamed poll response is written and flushed
frame by frame, and ends at H, even while data is flowing, or after 4 MiB of
data. It begins with a `HEARTBEAT` and carries another every third of the stall
bound, which the client sets; the interval has a floor of 100 ms. On a path that holds responses back, every
downstream byte waits for the response it rides in to end, and a yamux keepalive
answer that waited a full H would outlive its ping. So a streamed poll that
delivers nothing for the stall bound is dropped, and the client polls in
buffered mode: the broker ends a response as soon as it has anything to send, so
latency is one round trip per burst. This holds however the path behaves and
whenever it changes, mid-session included. One stall may be a hiccup -- a
retransmitted segment, a pause somewhere -- so the client tries streaming again
after 30 s, doubling the wait with each stall in a row up to 10 minutes; a
streamed poll that runs its course starts the count over. A response whose
first byte arrives only as it ends, after more than a second, is clearer
evidence, and the client then tries streaming again after 10 minutes.

The stall bound is two fifths of a keepalive ping's wait. yamux waits `min(10 s,
CCB_CARRIER_KEEPALIVE)` for an answer, so the bound is 4 s by default and shrinks
with a short keepalive. A byte held back reaches the client at most the bound
plus a round trip after it was written (the stall, then a buffered poll), and an
answer to a ping first crosses half a round trip the other way, which leaves a
round trip of up to two fifths of the ping wait for the path. A slow path that
streams is unaffected: its bytes keep arriving, however late the first.

**Hold time.** H is 25 s by default (`CCB_CARRIER_POLL_HOLD`), below the 30–60 s
idle timeouts of common load balancers. If held polls fail at a consistent elapsed
time, the client lowers H to 80% of it, and tries the configured H again after
10 minutes. Each write of a response must complete within 30 s, so a client
that stops reading does not hold its session. A quiet tunnel costs one request
per H, plus one sender request per yamux keepalive.

**Sessions.** The `SYN` carries the bearer token in `token` mode; after that the
session ID stands for it.

The broker keeps no state for a session until its first request. The `SYN` is
answered with an ID and key and nothing more; a `SYN` that is never followed
costs nothing after its answer. The first request presenting a valid ID and key
before the ID's expiry (30 s) is admitted by the broker's per-source limits
and lockouts (RATE_LIMITS.md "Carrier pipes"), takes a slot --
`CCB_CARRIER_MAX_SESSIONS`, and `CCB_CARRIER_MAX_PER_SOURCE` when set -- makes
the session and hands it to `Accept`. Later requests of the session are not
admitted again. A `SYN` from a locked-out source is answered `503` with
`Retry-After`. An ID starts one session: once used it is remembered until its expiry.
The broker remembers up to 64 used IDs per `CCB_CARRIER_MAX_SESSIONS` slot (at
least 100,000); at that limit new sessions wait until some expire. A first
request that finds no slot free, or the limit reached, is answered `503` with
`Retry-After`; nothing has been made, so the client retries it after that long,
or, if that is longer than what is left of its grace, fails the pipe at once. A
`SYN` that finds the broker full is answered the same way, and the client
retries the `SYN` after that long, with jitter, for up to 10 s before the dial
fails; a `Retry-After` longer than what is left of the 10 s fails the dial at
once. The client treats every `Retry-After` from the broker as a minimum: its
jitter adds up to a tenth again, at most 30 s, never less.

**Reconnect pacing.** After the broker refuses a pipe with a `Retry-After` --
a WebSocket upgrade answered `503`, an HTTPS `SYN` or first request answered
`503` -- the inside broker opens no new pipe until that long after the
refusal has passed, plus up to a tenth again (at most 30 s), whichever carrier
it uses; a caller whose deadline falls before then is told at once. When a
WebSocket dial fell back to the HTTPS carrier, the longer of the two
refusals' `Retry-After` counts. A `503` without the broker's `X-HTC-CCB`
header came from something in the path and does not count. The broker's
`Retry-After` is the time left on a lockout; the time until a rate limit
admits, spread at the rate for one a class or the broker shares; when the
used-ID set is full, the time the next place in it frees, after those
already promised to earlier refusals; or, for a full limit (sessions, pipes
not yet authorized, and a source's own `CCB_CARRIER_MAX_PER_SOURCE`, pending
and not-yet-authorized caps), a time on that limit's schedule, at most ten
seconds away, as RATE_LIMITS.md "Carrier pipes" describes. `Retry-After` is read in seconds
or as an HTTP date. A broker that
restarts no longer recognises the IDs it handed out: their requests are answered
`404`, and the client dials again. A
session with no request for 2H + 30 s expires, and its pipe fails as a dropped
WebSocket's does. `FIN` in both directions ends it at once. Request bodies are
capped at 1 MiB unauthenticated and 4 MiB with a token, or once the peer is
authorized; every `ACK` from the broker carries its current limit in an optional
trailing field, which an older peer ignores. Sessions are per process:
a load balancer in front of several brokers must route by the session path.

**Throughput.** Upstream is one request of up to the body cap in flight, so about
20 MiB/s at a 50 ms round trip through a proxy. Downstream, a streamed poll is
limited only by the 4 MiB response cap; buffered mode moves up to 4 MiB per round
trip. Unauthenticated and not yet authorized, the 1 MiB window bounds both
directions: about 10 MiB/s each way with 50 ms added per exchange on loopback,
against about 35 MiB/s from the node and 65 MiB/s to it once authorized.

**Redirects** are not followed. A carrier request answered with one fails, naming
where it pointed; the health check's `session` stage says so.

**Fallback.** With `CCB_CARRIER_FALLBACK = https`, a `wss://` next hop whose
upgrade fails in the path retries the same URL as an HTTPS carrier, and logs the
switch with its reason. "In the path" means a non-`101` answer without
`X-HTC-CCB`; a `426` from the broker, which it sends only when the upgrade
arrived without its `Upgrade` headers (an ingress or proxy removed them); or a
connection reset once the upgrade was sent. Any other refusal from the broker
does not fall back. After the switch, redials use the HTTPS carrier for an
hour; the first redial after that tries the WebSocket again. A working pipe is
never torn down to do so. Off by default: the health check, which applies the
same test, reports when it would help.

### 3.4 The WebTransport carrier (`transport/wtcarrier`)

A WebTransport session (draft-ietf-webtrans-http3) over HTTP/3, at the path of
the `wss://` listener and on the UDP port of the same number. Its pipe
implements `carrier.StreamPipe`: `MuxListener` and `MuxDialer` use its streams,
one bidirectional QUIC stream per connection, opened by either side, and run no
yamux. Everything above them is the same as for the other carriers.

**Admission.** The session request is checked as a WebSocket upgrade is, by the
same `wscarrier.Admission`: token, lockouts, rates and limits, with the same
answers, and the pipe comes out of the same listener. Before that, every client
proves its address with a QUIC Retry; a locked out address is refused before
its handshake; connections without a session are bounded in number and time.
There is no 0-RTT. Before the peer is authorized it may send 1 MiB, its streams
are charged for in advance, and a change of address closes the pipe.

**Flow control.** A stream starts with a window of 256 KiB, which grows to 8
MiB as the round trip needs. The streams of one connection do not limit each
other.

**Congestion control** is QUIC's NewReno, for the connection as a whole.
Streams with data to send take turns, a packet at a time. The library offers no
priorities between them.

**Health.** The client sends something every `CCB_CARRIER_KEEPALIVE` (15 s)
when it is quiet, and asks at that interval with a datagram that fills a packet,
which the server answers with another. Six questions in a row without an answer,
two seconds apart, close the pipe as failed by its path. A pipe that has sent
data and heard nothing for three seconds asks at once.

**Fallback and return** are in `carrier_webtransport.go`. Attempts are made one
after the other, not side by side: a WebSocket opened and not used counts
against the client's address at the broker.

**Measured** with `test/carrierbench`: eight bulk flows in each direction at
1 Gbit/s with a 20 ms queue, and a small request and its answer on a flow of its
own. "Two WebSockets" has the bulk flows on one and the small flow on the other;
the broker opens one. "8 MiB" is the yamux stream window, which the broker has at
256 KiB. CPU is seconds per GB, client and server.

| Round trip, loss | Carrier | Mbit/s up / down | Delay, median / p99 | CPU |
|---|---|---|---|---|
| 20 ms, 0 | WebSocket | 639 / 640 | 25 / 31 ms | 2.1 / 2.7 |
| | WebSocket, 8 MiB | 730 / 691 | 73 / 104 ms | 2.7 / 2.5 |
| | two WebSockets | 649 / 648 | 22 / 27 ms | 2.3 / 2.7 |
| | two WebSockets, 8 MiB | 733 / 729 | 29 / 42 ms | 2.7 / 2.6 |
| | WebTransport | 904 / 882 | 32 / 33 ms | 3.5 / 3.7 |
| 20 ms, 0.1% | WebSocket | 16 / 17 | 960 / 1495 ms | 8.7 / 7.1 |
| | WebSocket, 8 MiB | 20 / 21 | 11.1 / 23.4 s | 6.9 / 6.1 |
| | two WebSockets | 23 / 16 | 23 / 48 ms | 11.0 / 9.6 |
| | two WebSockets, 8 MiB | 23 / 21 | 23 / 45 ms | 9.1 / 8.3 |
| | WebTransport | 25 / 28 | 29 / 43 ms | 23.9 / 24.8 |
| 80 ms, 0 | WebSocket | 202 / 202 | 82 / 87 ms | 2.4 / 2.7 |
| | WebSocket, 8 MiB | 257 / 279 | 116 / 151 ms | 2.2 / 2.3 |
| | two WebSockets | 201 / 202 | 82 / 88 ms | 2.4 / 2.9 |
| | two WebSockets, 8 MiB | 249 / 281 | 82 / 90 ms | 2.4 / 2.4 |
| | WebTransport | 846 / 718 | 82 / 97 ms | 3.7 / 4.3 |
| 80 ms, 0.1% | WebSocket | 8 / 11 | 4.7 / 7.0 s | 10.5 / 6.5 |
| | WebSocket, 8 MiB (2 runs) | 6 / 5 | 47 / 90 s | 6.7 / 6.8 |
| | two WebSockets | 8 / 10 | 83 / 91 ms | 17.6 / 15.1 |
| | two WebSockets, 8 MiB | 10 / 12 | 83 / 153 ms | 20.5 / 13.5 |
| | WebTransport | 13 / 8 | 101 / 147 ms | 49.4 / 50.7 |

Uploads alone on a slow uplink, 40 ms round trip with a 100 ms queue; the
throughput is the same for all. The two WebSockets have a window of 1 MiB here;
one WebSocket with that window has a delay within 5% of the one shown.

| Uplink, uploads | Carrier | Delay, median / p99 | CPU |
|---|---|---|---|
| 2 Mbit/s, 64 | WebSocket | 9.8 / 9.8 s | 8.7 / 65.2 |
| | two WebSockets | 113 / 132 ms | 22.6 / 68.3 |
| | WebTransport | 480 / 550 ms | 81.6 / 91.3 |
| 10 Mbit/s, 64 | WebSocket | 2.2 / 2.3 s | 5.3 / 36.1 |
| | two WebSockets | 119 / 138 ms | 7.2 / 36.2 |
| | WebTransport | 189 / 213 ms | 59.0 / 66.6 |
| 50 Mbit/s, 256 | WebSocket | 1.8 / 1.8 s | 3.7 / 15.6 |
| | two WebSockets | 119 / 139 ms | 3.3 / 15.7 |
| | WebTransport | 177 / 200 ms | 26.3 / 32.8 |

The median delay over two WebSockets is as low as over WebTransport or lower in
all of these networks, for less CPU. WebTransport carries more on paths without
loss, and most on long ones: at 80 ms about four times as much as a WebSocket
with the broker's window, which is what limits that one, and about three times
as much as one with 8 MiB. With 0.1% loss all of them carry little.

Limits of these numbers: they are medians of three runs, and runs differ
(WebTransport at 80 ms without loss: 594 to 949 Mbit/s up). Both ends ran on one
otherwise idle machine (Linux 7.0, arm64), in network namespaces with `netem`
between them, not over a real network. TCP used CUBIC; the kernel had no BBR,
and QUIC has NewReno only.

---

## 4. Carrier B — Filesystem tunnel (detailed)

No sockets between the brokers. They rendezvous through a shared directory with
**NFS-like semantics**: reliable eventual visibility of appended bytes and created
files, *no* cross-client atomic append, *no* reliable change notification (so we
poll), and possibly *partial* visibility of a just-appended tail. The protocol is
designed around exactly those constraints.

### 4.1 Directory layout

```
<root>/                       # owned by the outside CCB (acceptor)
  .doorbell                   # single file; initiators bump its mtime on arrival
  inbox/                      # small: one empty marker per not-yet-engaged tunnel
    <conn-id>                 #   named after the conn-id; acceptor removes on pickup
  <ab>/                       # hashed fan-out: first 2 hex chars of the conn-id
    <cdef...>/                # rest of the conn-id -> one byte-pipe (one tunnel)
      c2s/                    # initiator→acceptor direction (client→server)
        000000.seg            # append-only segment, rolled at SegmentSize (128MiB)
        000001.seg
      s2c/                    # acceptor→initiator direction (server→client)
        000000.seg
```

The conn-id is a random unguessable token; hashing it into `<ab>/<cdef…>` fans the
work tree over up to 256 directories so none accumulates every tunnel (some
filesystems degrade with huge single-directory entry counts). The acceptor never
lists the work tree except once at startup (§4.1.1), so the fan-out exists purely
to bound per-directory size, not to speed a scan.

**Single writer per file.** The initiator only ever appends to `c2s/`; the
acceptor only ever appends to `s2c/`. This sidesteps NFS's lack of atomic
concurrent append — no file ever has two writers. ACKs for a direction are
*piggybacked* into the opposite direction's file (the reader of `c2s` is the
writer of `s2c`), so control still flows both ways with single-writer files.

#### 4.1.1 Arrival signalling — the doorbell

Listing the work tree on NFS is expensive, and doing it on a tight loop to spot
new initiators does not scale. Discovery is therefore two cheap levels — a
doorbell and an inbox — and the work tree is listed **only once, at startup**.

After creating its subtree and writing its SYN, the initiator (1) drops an empty
marker `<root>/inbox/<conn-id>` (O_TRUNC create, then fsync the inbox directory so
the entry reaches the server), and (2) **rings the doorbell** — bumps the mtime of
a single `<root>/.doorbell` file with one atomic `Chtimes` (`SETATTR`). The
acceptor watches only that one doorbell file's mtime with a cheap `stat`
aggressively (data-path poll interval); a change triggers a `readdir` of the
**inbox** — which is small, holding only markers not yet engaged. For each marker
the acceptor resolves the hashed work path `connPath(<conn-id>)`, and once the
initiator's `c2s` SYN segment is visible it engages the tunnel and removes the
marker (the acceptor owns inbox cleanup). A slow inbox scan every **30 s** is the
guaranteed backstop; the work tree itself is read only by the one-time startup
scan that re-engages tunnels that predate a restart.

*Does this race?* Yes, benignly. NFS may surface metadata **out of order** — the
acceptor can see the inbox marker before the initiator's work subtree (or before
its `c2s` SYN segment) is visible, since close-to-open only guarantees freshness
at open and the directory attribute cache may not have expired. So the acceptor
does **not** assume the work subtree is present when a marker appears: if
`connPath(<conn-id>)/c2s/000000.seg` does not yet resolve, the marker is left in
place and retried on the next scan. A ring triggers several **follow-up rescans**,
and the 30 s inbox scan is the hard backstop, so a marker whose subtree is briefly
invisible is *retried*, never lost. The marker is removed only once the tunnel is
engaged (or by the initiator's own cleanup on a failed dial, or the age-sweep for
orphans). Prompt detection also depends on the mount's attribute-cache timeouts
(`actimeo`); the backstop makes correctness independent of them. The acceptor
never prunes its "seen" set from a listing (a transiently-stale view could
otherwise cause a double-accept); entries are forgotten only when a tunnel is
reaped or fails its handshake.

*Why `Chtimes`, not append or `truncate`?* The doorbell is shared by *many*
initiators (one outside CCB serves many inside CCBs), so the ring op must be safe
under concurrent writers. `O_APPEND` on NFS is **TOCTOU** — the client reads the
size then writes at that offset, so concurrent appenders clobber each other and a
stale-small cached size can even make a write land mid-file, so size is *not*
reliably monotonic. `truncate` only signals via a size change, so it must either
grow monotonically (append with extra steps, same race) or return to a prior size
(the `SETATTR` may be elided and is undetectable between samples). `Chtimes` is a
single atomic `SETATTR`: no read-modify-write, no growth, no torn content. Its
weaknesses are benign because the doorbell is only a *hint* — correctness is the
authoritative `readdir` plus the 30 s backstop: coarse server mtime granularity
can merge closely-spaced rings (adds latency, never loses a tunnel), and clock
skew / backward stamps still register because the acceptor compares to the *last
mtime it observed*, not to its own clock. A dedicated file is also chosen over
watching the root directory's own mtime because file attributes refresh faster by
default (`acregmin` ~3 s vs `acdirmin` ~30 s).

### 4.2 Frame format (TLV + sequence)

Every segment is a sequence of self-delimiting frames:

```
 offset  size  field
   0      1    type        (see 4.3)
   1      1    flags       (reserved, 0)
   2      8    seq         uint64, per-direction monotonic frame index (from 0)
  10      8    dataOff     uint64, cumulative DATA payload bytes BEFORE this frame
  18      4    length      uint32, payload length
  22      L    payload
 22+L     4    crc32c      over bytes [0, 22+L)
```

Header is 22 bytes; trailer is a 4-byte CRC32C (Castagnoli). The CRC + length let
the reader **detect a partial/torn tail**: if fewer than `22+length+4` bytes are
available, or the CRC fails, the frame is "not yet complete" — the reader waits
and re-reads (NFS may expose the append in pieces). Only a CRC mismatch on a frame
whose bytes are *fully* present and followed by a later valid frame is treated as
corruption (fatal).

`dataOff` makes ACK/backpressure/reaping arithmetic exact: an ACK names a
cumulative DATA byte count, independent of how frames were chunked or rolled.

### 4.3 Frame types

| type       | dir writer emits | payload                     | meaning |
|------------|------------------|-----------------------------|---------|
| `SYN`      | first frame      | version + params (seg size, window) | open this direction; params negotiated by min() |
| `DATA`     | as needed        | stream bytes                | ordered stream payload |
| `ACK`      | as needed        | uint64 cumulative DATA bytes consumed *in the opposite direction* | flow control + reap trigger |
| `HEARTBEAT`| periodic         | uint64 wall-clock nanos (debug) | liveness; also carries a fresh ACK |
| `FIN`      | last data frame  | —                           | half-close: writer will send no more DATA |
| `ERROR`    | terminal         | UTF-8 message               | abort the whole pipe with a reason |
| `ROLL`     | last in a segment| uint32 next segment index   | "continue reading in NNNNNN.seg" |

Every non-DATA frame still advances `seq`; `ACK`/`HEARTBEAT` do not advance
`dataOff`. `HEARTBEAT` and `ACK` are written opportunistically by the same single
writer, so the reader sees a single ordered stream per direction.

### 4.4 Establishment (SYN)

1. Initiator creates `root/<conn-id>/c2s/` and appends `SYN` to `c2s/000000.seg`.
2. Acceptor's `Listen` loop polls `root/` for new subdirectories. On seeing
   `<conn-id>/`, it opens `c2s` for reading, reads the `SYN`, creates
   `<conn-id>/s2c/` and appends its own `SYN` to `s2c/000000.seg`.
3. Initiator polls `s2c/000000.seg`, reads the acceptor's `SYN`.
4. Both sides have exchanged `SYN` ⇒ the pipe is **ESTABLISHED**; params are the
   element-wise `min` of the two SYNs. If either side sees no peer `SYN` within
   `HandshakeTimeout`, it `ERROR`s / abandons the subdir.

### 4.5 Flow control & backpressure

Sliding window, TCP-like, in DATA bytes:

- Writer tracks `sent` (cumulative DATA bytes written) and `peerAck` (highest ACK
  received from the reader). It **blocks** a `Write` when
  `sent - peerAck >= Window` (default 8 MiB), until an ACK advances `peerAck` or
  the write deadline fires. This is the "refuse to write when more than a threshold
  of unacked data is outstanding" requirement.
- Reader emits an `ACK` (piggybacked into its own write direction) at least every
  `Window/4` bytes consumed, and on a timer, and on FIN. The ACK's value is the
  reader's cumulative consumed `dataOff`.

This bounds on-disk backlog to ≈`Window` per direction plus one segment, so a slow
or stalled reader cannot make the writer fill the filesystem.

### 4.6 Segment rotation & reaping

- **Rotate**: when the current segment would exceed `SegmentSize` (128 MiB), the
  writer appends a `ROLL{next}` frame and starts `NNNNNN+1.seg`. `ROLL` is the
  only way the reader advances files — it never guesses from size, so a
  mid-rotation NFS view is unambiguous.
- **Reap**: the writer records each *closed* segment's ending `dataOff`. When a
  received ACK ≥ that value (the reader has consumed the whole segment) the writer
  `unlink`s it. Single-owner deletion (the writer removes only its own direction's
  files) avoids racing the reader. The current segment is never reaped.
- **Teardown / GC**: the acceptor owns the root, so it is responsible for reaping
  a tunnel's subtree. Each pipe exposes `Done()`, closed when the pipe is terminal
  for *any* reason — a clean `Close` (both sides finished), a peer `ERROR`, or an
  idle/heartbeat/ACK timeout (a FIN half-close is **not** terminal). The acceptor
  removes the `<conn-id>/` subtree as soon as its pipe's `Done()` fires. The
  *initiator* cleans up its own subtree if a dial never establishes (handshake
  timeout / error) — the acceptor never engaged it, so ownership stays with the
  initiator for that case. A re-dial always uses a fresh random conn-id, so a
  reaped-then-reconnecting client never collides.
- **Age-sweep** (crash residue): the two cases the above does not cover are an
  orphaned inbox marker (a client that died after dropping the marker but before
  its work subtree became visible, so it is never engaged) and a stale work
  subtree (a partial/abandoned handshake, or one both of whose peers died). An
  infrequent acceptor sweep (`AgeSweepInterval`, default 10 m — the *only* routine
  walk of the work tree) removes any inbox marker or work subtree that is not
  engaged (not in `seen`) and has had no activity for `AgeSweepThreshold`
  (default 15 m). The threshold comfortably exceeds how idle a live tunnel can
  look, and an engaged tunnel is skipped (it is reaped via `Done()` instead), so
  neither an in-flight nor a live-but-quiet tunnel is ever swept. Last activity is
  the newest mtime among a subtree's segment files and direction directories (the
  directories are the fallback so a freshly-created empty subtree reads as recent).

### 4.7 Reader loop (polling)

Read frames from the current segment at the last read offset while a *complete*
frame is available (4.2). On a partial tail or EOF, wait and retry with an
**adaptive backoff**: `PollInterval` after the last new data (default 10 ms),
doubling on each empty check (20, 40, … ms) up to `PollMax` (default 320 ms),
then holding at `PollMax`; any new frame snaps the wait back to `PollInterval`.
On `ROLL`, open the next segment (waiting for it to appear) and continue. On
`FIN`, mark the recv side closed. On `ERROR`, fail the pipe.

On a **network filesystem** (§4.8) each empty check first reopens the segment
**close-to-open** — closing and re-opening forces a fresh `GETATTR`, so the
subsequent `stat`/`read` observe the server's current size and bytes rather than a
stale client attribute/data cache. On a local FS the fd is kept open (the page
cache is already coherent), so the backoff is pure sleeping.

### 4.8 Filesystem-mode detection

The fsync-batching (below) and close-to-open reads matter only on a filesystem
without coherent cross-host caching. fstun detects this once, on the root: on
Linux via `statfs` f_type against a set of network magics (NFS, Lustre, CephFS,
SMB/CIFS, GFS2, OCFS2, GPFS, AFS, FUSE); on other OSes it assumes local.
`Config.NetworkFS` (a `*bool`) overrides detection either way. On a local FS the
carrier skips all of the fsync/reopen overhead.

### 4.9 `net.Conn` semantics

- `Read`: returns reassembled DATA payload; blocks until data, FIN (→ `io.EOF`),
  ERROR (→ that error), or the read deadline (→ timeout error).
- `Write`: frames payload as one or more `DATA` frames (chunked to a max frame
  size), appends, applies the §4.5 backpressure; respects the write deadline.
- `Close`: writes `FIN`, flushes, stops the loops; idempotent. Full close after
  both FINs lets the acceptor reap the subdir.
- `SetDeadline`/`Set{Read,Write}Deadline`: drive the loop selects.
- `LocalAddr`/`RemoteAddr`: synthetic `fstunAddr{root, connID, role}`.

Durability / visibility note: on a network FS the writer coalesces appends and
`Fsync`s them within `FlushInterval` (default 5 ms) — a Nagle-like batch, so a
burst becomes one round-trip to the server instead of one per frame — and also
fsyncs on a segment `ROLL`, on `Close` (flushing the `FIN`), and immediately for
the `SYN` (`syncNow`). On a local FS it does not fsync at all (a peer sees writes
through the shared page cache; `Sync` opts into per-append fsync only for crash
durability). A frame is only "real" to the reader once its bytes (and CRC) are
visible, and torn tails are tolerated (4.2), so no cross-host locking or atomic
rename is required on the data path — only the append-only + single-writer
discipline.

### 4.10 Failure modes

- **Slow/dead reader**: backpressure stalls the writer (bounded backlog); heartbeat
  gap → the writer `ERROR`s/closes after `IdleTimeout`.
- **Partial NFS visibility**: tolerated by the CRC/length framing (4.2).
- **Crash**: stale subdir reaped by age; yamux keepalive tears down half-open
  logical streams above.
- **Clock skew**: heartbeat payload timestamps are debug-only; liveness is measured
  locally (time since last frame observed), not by comparing peer clocks.

---

## 5. Carrier C — command and stdio carriers (`transport/cmdcarrier`, implemented)

The carriers above each speak a protocol of their own. This one speaks none: it
runs a command and takes the child's **stdin and stdout** as the pipe. What the
command is, is the operator's business.

```
CCB_OUTBOUND_NEXT_HOP = cmd:ssh -W outside-ccb.example.org:9700 bastion.site.edu
CCB_OUTBOUND_NEXT_HOP = cmd:ssh bastion.site.edu htc-ccb -carrier-stdio
CCB_OUTBOUND_NEXT_HOP = cmd:kubectl exec -i ccb-relay -- htc-ccb -carrier-stdio
```

The point is not SSH specifically. It is that an SSH carrier implemented against
`golang.org/x/crypto/ssh` would reimplement `ssh_config` badly — no `ProxyJump`,
no `ControlMaster`, no GSSAPI, no certificates, no agent, no `Match` blocks — and
sites want exactly those. Running the system `ssh` gets all of it for free, from
people who already know how to configure it, and the same mechanism reaches a
container or a site's bespoke gateway wrapper without another transport package.

Two properties come with SSH that no other carrier here has. A site middlebox
cannot transparently interpose on it: host-key pinning is the whole point of the
protocol, where a TLS-intercepting proxy reads a WebSocket carrier's bearer token
in plaintext (§3, and `CARRIER_AUTH.md` §6). And the credentials already exist at
the sites that need this. What it costs in exchange is a Unix account and an
`authorized_keys` entry per inside broker, where a WebSocket carrier needs only a
URL and a token the node already had.

### 5.1 The command is not run through a shell

The command line is everything after `cmd:` in `CCB_OUTBOUND_NEXT_HOP` or
`CCB_CARRIER_LISTEN`, so in a list of next hops a `cmd:` entry comes last.
An `fs:` entry likewise takes the rest of the value. It is split with shell-like quoting — single quotes
literal, double quotes literal but for `\"` and `\\`, backslash escapes outside
quotes — and then executed directly. There is no shell, so no variable
expansion, no globbing, no pipelines, no redirection.

An **unquoted** shell metacharacter is refused rather than passed through as a
literal argument, because treating it as one is never what the operator meant:

```
cmd:ssh host htc-ccb | tee log
                     ^ refused: the command is executed directly, not through a
                       shell, so shell syntax does not work here
```

Quote it and it is kept, so a genuine argument containing one is still
expressible: `cmd:ssh -o 'ProxyCommand=nc -X 5 -x proxy:1080 %h %p' host`.

`argv[0]` is resolved against `PATH` when it names no directory, and the resolved
absolute path is logged. On a broker running as root that makes `PATH` part of a
security decision, so prefer an absolute path.

### 5.2 Why the child's stderr is kept

Starting the child is not the same as the carrier working. `ssh` takes seconds
to authenticate and, when it fails, says so on stderr and exits — so the carrier
dies as a bare EOF on a pipe, which says nothing at all. The carrier therefore
retains the child's most recent stderr lines and attaches them, with its exit
status, to the error:

```
carrier command "ssh bastion htc-ccb -carrier-stdio" exited (exit status 255);
its last output was: Permission denied (publickey).: EOF
```

Each line is also logged at debug level as it arrives, so a chatty-but-working
`ssh` ("Warning: Permanently added …") leaves steady state quiet while remaining
available. The staged carrier check (`-carrier-check`) reports it the same way.

### 5.3 The far end: `stdio:`

```
CCB_OUTBOUND_NEXT_HOP = stdio:        equivalently, htc-ccb -carrier-stdio
CCB_CARRIER_LISTEN    = stdio:
```

A broker started as the far end of a `cmd:` carrier takes **its own** stdin and
stdout as the pipe. Three things happen when it does, each closing a way the
carrier would otherwise break:

- The descriptors are duplicated and **fd 1 is pointed at fd 2**. The pipe carries
  a framed protocol, so one stray write to stdout — a library's `fmt.Println`, a
  panic trace — would corrupt it, surfacing as an unintelligible yamux error at
  the other end. After the redirect a stray write lands in the log instead. The
  daemon claims the descriptors before it loads config or starts logging, so the
  window in which anything could write is as close to empty as it can be.
- fd 0 is pointed at `/dev/null`, so nothing that reads stdin can steal carrier
  bytes.
- The duplicates are made non-blocking when they are pipes or sockets, which makes
  them pollable and so able to take deadlines. A terminal is left alone:
  `O_NONBLOCK` lives on the open file description, shared with everything else
  that has the terminal open. Nothing in the stack requires pipe deadlines —
  yamux implements deadlines on its own streams and never sets one on the
  underlying pipe — so this is a nicety, not a requirement.

A stdio carrier has **exactly one** pipe and can never obtain another. When it
closes, the broker has no route to the pool and the pool has no route to it, so
it shuts down rather than idling unreachably (`Server.CarrierExhausted`). Every
other carrier is re-established on demand, so only this one can reach that state.

### 5.4 Raw TCP pipes (`transport/tcpcarrier`)

A relayed carrier needs somewhere to land. `ssh -W broker:9700 bastion` hands the
inside broker a byte stream with nothing of ours on the bastion — but the outside
broker's CEDAR port cannot accept it, because that port expects one CEDAR
connection per socket, not a multiplexed carrier. Hence:

```
CCB_CARRIER_LISTEN = tcp://:9700          outside broker
```

`tcp://host:port` is a **raw carrier pipe**, not the broker's CEDAR port; a bare
`host:port` still means ordinary CEDAR and is not a carrier at all. The same
endpoint is what `ssh -L`, `kubectl port-forward` and `socat` deliver, and it is
the simplest fixture for testing everything layered above a pipe.

It authenticates nobody. That is the posture of `CCB_CARRIER_AUTH = none` and
rests on the same argument (`CARRIER_AUTH.md` §6): the identity behind every
authorization decision comes from the CEDAR handshake on the first command, not
from the transport. What the transport must still do is bound what an
unauthenticated peer can consume — `carrier.LimitListener`
(`CCB_CARRIER_MAX_SESSIONS`, `CCB_CARRIER_MAX_PER_SOURCE`) plus `MuxListener`'s
first-stream probation. Unlike the WebSocket carrier there is no TLS, so this
endpoint belongs inside something that provides confidentiality — an SSH tunnel,
a VPN, a loopback address. `Listen` says so when the bind address is not
loopback.

### 5.5 Direction is not role

Every carrier before this one welded two choices together: the inside broker
dialed, the outside broker accepted. A command carrier separates them, because
the useful topologies need both halves of the cross-product.

```
                       obtains its pipe by …
                   dialing / spawning        accepting
inside broker   │ ws, fs, tcp, cmd        │ stdio                    │
outside broker  │ cmd                     │ ws, fs, tcp, stdio       │
```

The new cell is the bottom-left, and it is the one the restrictive sites need:
the **outside** broker reaches into a network it cannot dial into by running
`ssh login-node htc-ccb -carrier-stdio`, and the broker that starts there plays
the **inside** role over the very same pipe. Nobody dials the inside broker and
the inside broker dials nobody; the carrier is a process the outside broker
started. (It is also the shape that lets the outside broker stage the binary and
control its startup, once an embedded SSH client replaces the system one.)

`transport/carrier` carries the split:

- `PipeSource` yields pipes — `Dialing` (a fresh pipe per call), `Accepting` (from
  a `net.Listener`), `OnePipe` (the inherited one).
- `SourceListener` presents any source as a `net.Listener`, so the outside role
  runs over a dialing source unchanged.

Which role a broker plays is still decided by **which knob** the address appears
in — `Upstream.BrokerAddr`/`CCB_OUTBOUND_NEXT_HOP` for inside, `CCB_CARRIER_LISTEN`
for outside — so no new knob was needed for any of this.

Two details `SourceListener` has to get right:

- **One pipe at a time.** `MuxListener` accepts pipes in a loop, so an outside
  broker on `cmd:ssh node htc-ccb` would spawn a second `ssh` the instant the
  first pipe was handed over, and keep going. A listener over a *dialing* source
  holds one pipe and obtains the next only once that one closes. A listener over
  an accepting source must not do this: there, many pipes at once is the point.
- **Retry inside `Accept`.** `MuxListener` stops accepting on the first error its
  inner listener returns, so a bastion that is briefly unreachable must not
  surface as one — the outside broker would give up permanently on the first
  blip. `Accept` retries with backoff (default 1s → 60s, jittered) and returns an
  error only once closed or exhausted.

### 5.6 Configuration

| Knob | Meaning |
|---|---|
| `CCB_CARRIER_COMMAND_ENV` | `NAME=VALUE` entries added to the child's environment. Unset, the child inherits the broker's — which is what lets `ssh` find `HOME` (and so `~/.ssh/config` and known-hosts), `SSH_AUTH_SOCK` and `KRB5CCNAME`. |
| `CCB_CARRIER_COMMAND_DIR` | The child's working directory; unset means the broker's own. |
| `CCB_CARRIER_COMMAND_GRACE` | Seconds a closing carrier gives the child after `SIGTERM` before `SIGKILL` (default 2). The pipes are closed first, so a well-behaved `ssh` already has EOF on stdin and is leaving anyway. |
| `CCB_CARRIER_RETRY_INITIAL` | Seconds before an outside broker retries a carrier it obtains by reaching out (default 1). |
| `CCB_CARRIER_RETRY_MAX` | Ceiling on that backoff, in seconds (default 60). A carrier that is failing is usually failing for a reason that will not clear in a second, and a broker spawning an `ssh` per second against a site's bastion looks like an attack. |

The child runs in its own process group, so a terminate aimed at the group
reaches whatever `ssh` itself spawned (an askpass helper, a `ProxyCommand`), and
a Ctrl-C in the broker's terminal does not race the broker to kill the carrier.

A command or stdio peer has no network address of its own, so — exactly as for a
WebSocket peer (§3) — host and netblock terms in `ALLOW_DAEMON` match no such
registrant and fail closed. Carrier registrants must be admitted by an identity
term, and reconnect IP pinning does not apply to them.

---

### 5.7 The far end need not be a broker

Everything above assumes the inside end of a carrier is a second CCB: it
authenticates local daemons, allocates its own CCBIDs, and registers upstream,
so it needs HTCondor configuration, credentials and an authorization policy on
the far host.

It can instead be a **splice helper** (`transport/splice`,
`cmd/htc-ccb-splice`): a byte relay that accepts local connections and copies
each onto its own stream of the carrier. It terminates nothing.

```
   inside CCB                                 splice helper

 EP --CEDAR--> inside CCB                EP ------CEDAR (end to end)------> outside CCB
                    |                       \                                  ^
                 CEDAR                       \ bytes                           |
                    v                         v                                |
               outside CCB               helper ------------ carrier ----------+
                                       (accept, copy, copy)

 contact: <outside>#42#17                contact: <outside>#P#T
          two hops, two brokers                   two ids, ONE broker
```

A client cannot tell the two apart: both give it a nested contact, both put it
on the streaming path, and in both the EP reverse-connects to whatever is on
its own side of the pipe. What differs is entirely server-side — with a helper
the outside broker owns both ids and collapses the hop locally instead of
forwarding it to a peer.

| | inside CCB | splice helper |
|---|---|---|
| far host runs | a broker: CEDAR, authz, credentials, config | `io.Copy` |
| staged payload (linux/amd64, gz) | 4.71 MiB | **1.43 MiB** |
| authorization | on the far host | at the outside broker |

Use it where the far host is one you are staging onto rather than
administering, and the inside CCB where you want the authorization boundary
near the daemons. See `SPLICE_HELPER.md` for the model, what it costs, and the
experiments behind each decision.

## 6. Carrier D — the embedded SSH carrier (`transport/sshcarrier`, implemented)

The `cmd:` carrier reaches a host by running the system `ssh` (§5). This one
speaks SSH itself. Both exist on purpose, and which to prefer is a real choice
rather than a migration.

### 6.1 What embedding buys, and what it costs

Three things the spawned `ssh` cannot do:

- **Stage the binary.** The broker can put `htc-ccb` on the far host before it
  runs anything, so a cluster needs nothing installed in advance (§6.3). With
  `cmd:` the pipe *is* the child's stdin, so there is no second channel to send
  a binary over.
- **Finish a login that needs a person.** The client's auth callbacks are
  reachable, so a password or one-time code can be routed to an administrator
  and answered (§6.6). The spawned `ssh` talks to a terminal the broker does
  not have.
- **Watch startup step by step.** Connect, platform, stage, exec are separate
  and separately reportable, rather than inferred from an exit status and
  whatever `ssh` chose to print.

What it costs is everything `ssh_config` does for free: `ProxyCommand`,
`ControlMaster`, `Match` blocks, certificates, GSSAPI, and every per-host
option a site already maintains. **A site that needs those and does not need
the three above should use `cmd:`** — it is not a lesser option, and
reimplementing `ssh_config` here is explicitly not a goal.

`ProxyJump` is the one exception, implemented here rather than deferred to
`cmd:` (§6.4). A bastion is not an optional convenience for this carrier: the
clusters worth staging onto are largely the ones you cannot reach directly, so
a carrier that cannot cross a bastion cannot reach its own best case.

```mermaid
flowchart LR
    OUT["htc-ccb<br/>outside broker"]
    B["bastion<br/>login.example.edu"]
    T["login node<br/>no htc-ccb installed"]
    IN["htc-ccb -carrier-stdio<br/>staged, inside broker"]

    OUT -->|"ssh, hop 1"| B
    B -.->|"direct-tcpip<br/>inside hop 1"| T
    T --> IN
    IN -->|"yamux over the session's stdio"| OUT
```

### 6.2 Host keys

There is no mode that accepts an unverified key, and a configuration with no
host-key policy is an error rather than a permissive default. A carrier hands
the whole tunnel to whatever answers the address, so the first connection is
exactly the one that must already know what it is talking to. There is no
trust-on-first-use anywhere in the package.

Keys live in `known_hosts`, in the format `ssh(1)` uses — **not** in the
broker's database, although the broker has one and persists plenty there. The
list is not state the broker owns; it is the administrator's decision about
what a host is, and three things follow:

- It has to be legible to the `ssh` that same administrator runs by hand when a
  connection fails. A trust anchor in a SQLite blob can disagree with their
  terminal and nothing explains why.
- The session database is explicitly disposable — losing it costs sessions and
  that is fine. A trust anchor whose loss is routine would quietly regenerate,
  which is trust-on-first-use through the back door.
- It is encrypted under the pool signing key, so putting host keys there makes
  a pool-key problem into an SSH-trust problem for no reason.

Where a database *would* win is a fleet: 500 brokers, one key rotation. That
is config management's job, so `CCB_CARRIER_SSH_HOST_KEY` takes the same
`known_hosts` lines inline — one config change, pushed, and no file to mount
into a container. Still the operator declaring what the host is.

A refusal says what to do about it: the fingerprint that was offered, the file
to add the line to (or the setting, when no file is configured), the line
itself, and the `ssh-keyscan` command that produces the same line, with a note
that it reads the key from the host and so shows what is answering rather than
confirming which host that is. A changed key says that a rotation and an
interposed host look alike from here, and leaves the call to the person who can
find out.

### 6.3 Zero-touch staging

`DialStaged` connects, asks the host what it is (`uname -s -m`), puts the
binary there if that exact build is not already present, and runs the staged
copy.

The remote name contains the content hash, which is what makes this cheap
enough to do on every connect: a host that already has this build is left
alone, so a broker re-establishing its carrier on every blip does not move
22 MB each time, and two brokers staging different builds cannot overwrite each
other. The upload goes to a temporary name and is renamed into place, so a
half-written binary is never at the path anyone executes, and the size is
checked afterwards rather than trusted — a truncated upload is caught here
instead of surfacing later as an unintelligible exec failure. A binary built
for the wrong platform is refused before the transfer, not after.

The command is derived from where the binary landed, so an operator configures
a host and a binary rather than a path they would otherwise have to keep in
step with the install. `CCB_CARRIER_SSH_COMMAND` overrides it for a site that
installs the binary its own way.

```mermaid
sequenceDiagram
    participant OUT as outside broker
    participant SSH as sshd on the far host
    participant FAR as staged htc-ccb

    OUT->>SSH: connect, verify host key, authenticate
    OUT->>SSH: uname -s -m
    SSH-->>OUT: Linux aarch64  →  linux/arm64
    Note over OUT: pick the linux/arm64 build:<br/>named file, directory, or compiled in
    OUT->>SSH: test -x ~/.cache/htc-ccb/htc-ccb-<hash>
    alt not there
        OUT->>SSH: upload to a temp name, rename, re-check the size
    else already there
        Note over OUT,SSH: nothing moves; the hash IS the name
    end
    OUT->>SSH: upload the staged configuration (content-addressed too)
    OUT->>SSH: exec env -i CONDOR_CONFIG=... htc-ccb-<hash> -carrier-stdio
    FAR-->>OUT: yamux over the session's stdin/stdout
```

#### 6.3.1 What gets staged: `htc-ccb-splice`

What crosses the network is `cmd/htc-ccb-splice`, not `htc-ccb`, and not a
broker of any kind.

It is a byte relay: it accepts connections on the far host and copies each
onto its own stream of the carrier (§5.7). It terminates no CEDAR, allocates
no CCBIDs, authenticates nobody and reads no configuration. Everything the
staged *broker* used to do on that host — authorization policy, upstream
registration, the outbound proxy — happens at the outside broker instead.

| linux/amd64, stripped | raw | gzipped |
|---|---|---|
| `htc-ccb` | 16.0 MiB | 6.59 MiB |
| `htc-ccb-relay` (the former staged broker, `-tags condor_nosqlite`) | 11.7 MiB | 4.70 MiB |
| **`htc-ccb-splice`** | **3.4 MiB** | **1.43 MiB** |

Size is the smaller half of why. The helper holds no keys, so a compromised
staged binary is a pipe rather than a broker identity, and a host you are
staging onto is precisely one you are not administering.

`-tags condor_nosqlite` still matters to the build: `golang-htcondor/daemon`
links the SQLite session store unconditionally, and whether the tag took
effect is invisible in behaviour and visible only in size, so
`scripts/embed-builds.sh` asserts the dependency is actually gone rather than
trusting the flag.

A full `htc-ccb` **is** accepted, and run as `htc-ccb -carrier-splice`: the
same byte relay inside a larger file, so it is a size preference rather than a
different topology. It is tried after the helper, and the broker's own running
binary after that, because the difference is 4.6x on the wire and is paid on
every host that has not seen this build.

#### 6.3.2 Which build, for which host

The far host's architecture is discovered, not configured, so there are four
places the matching build can come from, tried in this order:

| Source | Knob | For |
|---|---|---|
| A named file | `CCB_CARRIER_SSH_STAGE_BINARY` | One architecture, or a build you want to pin. Refused if it is for the wrong platform — before the transfer, not after. |
| A directory of builds | `CCB_CARRIER_SSH_STAGE_BINARY_DIR` | A mixed fleet. `htc-ccb-splice-<os>-<arch>`, or `htc-ccb-<os>-<arch>` — the helper is preferred when both are there. |
| Compiled into the broker | *(a build-time choice)* | A single-file install with nowhere to keep a directory. Only an `htc-ccb` built with `-tags embedremote` carries any. |

The directory outranks a compiled-in copy, so a site that ships its own builds
keeps control of what lands on its hosts even when both exist.

A fourth source is the broker's own running binary, for a far host of its own
platform, run with `-carrier-splice`. It is last because it is the largest,
and it is what makes staging always work: it also lets the embedded set skip
the host platform, halving what `-tags embedremote` costs. The trade is bytes
on the wire — 6.59 MiB gzipped rather than 1.43 MiB, once per host per version
— so a site staging onto many hosts of its own kind should carry the helper
build anyway (`SELF=`).

**A broker never needs to carry a copy of itself.** A linux/amd64 `htc-ccb`
staging onto a linux/amd64 host already has a binary that runs the role, on
disk, so it sends that. Self-staging is last because it is the largest of the
four — the running binary is the full `htc-ccb` where the other sources would
be the smaller relay — but it means staging always works, for that platform,
with nothing configured at all.

The consequence is that an embedded set only ever needs the *other* platforms.
For the usual linux/amd64 release that is linux/arm64 alone, so `-tags
embedremote` costs about 4.7 MB rather than the ~13 MB two full binaries would.
`scripts/embed-builds.sh` skips the platform it is building for; `SELF=` turns
that off for a binary embedded into releases for several.

A platform with no build at all fails by name, and the error lists what *was*
available and both ways to make one. "No `linux/arm64` build" is not
actionable on its own: the usual cause is that the build was never made, and
that is invisible unless the error says which ones were.

Nothing is committed under `remotebin/builds/`: a binary in git is a multi-MB
blob per release, and the release workflow has the builds already. The script
compiles `CGO_ENABLED=0` (the far host's libc is unknown by definition) and
strips symbols with `-s -w`.

### 6.4 Across a bastion

`CCB_CARRIER_SSH_PROXY_JUMP` takes the hops `ssh -J` takes, nearest first:
`[user@]host[:port]`, comma-separated. Each hop is reached through the one
before it over a `direct-tcpip` channel — the same mechanism `ssh -J` uses, not
a shelled-out `nc`.

**Every hop is verified against the same host-key policy as the destination.**
A bastion is the host best placed to see everything the carrier carries, so
there is no mode in which an intermediate hop is trusted more cheaply than the
endpoint. A jump host missing from `known_hosts` is refused exactly as the
destination would be, and says so with the hop's own fingerprint.

The same credentials are offered at every hop unless a hop carries its own
user. One point worth knowing, because it is invisible when it bites: every
key — agent and file alike — is offered through a *single* publickey method.
`x/crypto/ssh` tries each method **name** at most once, so a second
`ssh.PublicKeys` is silently skipped; a list of identity files built as one
method each would offer only the first key, and a bastion wanting any other
would fail with `no supported methods remain` and no hint why.

### 6.5 What the staged helper is configured with

Nothing. That is the point.

The staged process is a splice helper (§5.7): it accepts connections on the
far host and copies each onto its own stream of the carrier. It terminates no
CEDAR, allocates no CCBIDs, authenticates nobody and reads no HTCondor
configuration. The only thing it is told is where to listen:

```
CCB_CARRIER_SSH_HELPER_LISTEN = 127.0.0.1:9700
```

Daemons on that host name that address as their CCB, and the authorization
boundary stays at the outside broker, which is the one with the credentials
and the policy.

**This replaced a much larger contract.** A staged *broker* had to be started
with `env -i` — no environment beyond `HOME` and `PATH`, `CONDOR_CONFIG`
pointing at a file the outside broker put there — because HTCondor reads every
`_CONDOR_<PARAM>` from the environment and lets it override the config files.
A login node that already ran a pool would otherwise hand the staged broker
that pool's security settings, trust domain and token directory, and the
symptom was an authentication failure with nothing in it to say where the
setting came from. The staged configuration file was then the *only* channel
to the remote process, since there is no command line to edit on a host you do
not install on.

A byte relay has none of that surface: no settings to capture, no trust domain
to inherit, no credentials to leak if the far host is hostile. The default
`:9618` is still the port a login node most likely already has in use, which
is why the listen address remains worth setting.

### 6.6 A login only a person can finish

When the far server asks for a password or a keyboard-interactive answer, the
carrier asks a `Prompter`. The broker implements that over its own CEDAR
command surface (§6.7).

Two rules shape the behaviour, and the second is the useful one:

- **Nobody attached means fail now, not wait.** Waiting holds a doomed
  handshake open for a timeout.
- **Having failed that way, do not retry.** The server will ask the same
  question and there will still be nobody to answer. Retrying is not merely
  wasted: at a site whose bastion counts failed logins, a broker reconnecting
  on a timer is a broker that gets the account locked. Measured on a listener
  with a one-millisecond backoff and no gate: 248 attempts in 300 ms.

So the carrier **parks** (`carrier.HumanGate`), and an operator's arrival is
what releases it — not a clock. Everything else is still retried on the
ordinary backoff, because parking a transient blip behind a human turns a
network fault into an outage.

```mermaid
flowchart TD
    D["dialing"]
    U["up — carrying the tunnel"]
    B["backing off"]
    P["parked"]

    D -->|"authenticated"| U
    U -->|"the pipe broke"| D
    D -->|"network fault, host down, refused"| B
    B -->|"after the backoff"| D
    D -->|"asked for input, nobody attached"| P
    P -->|"an operator attached"| D
```

The only edge out of **parked** is an operator attaching. No timer leads out of
it, which is the point: every retry from there is a failed login against a
host that will ask the same question again.

The key methods are offered first, so a host that takes a key never wakes
anyone, and a server that sends an empty challenge — some do, when they cannot
tell in advance whether one is needed — summons nobody.

### 6.7 The operator console

```sh
htc-ccb -finish-login <broker-address>
```

Attaching releases the gate, so the parked carrier retries at once and its
question arrives on that same connection. Turning up to answer and telling the
carrier to try again are one act, which is why there is nothing to poll.

```
Attached to ccb.example.org:9618; waiting for a login to finish.

The broker is logging in to login.cluster.edu:22 as ccb.
Two-factor required
Verification code: ******
The broker accepted the answer.
```

Attaching to a healthy broker is not an error: it reports that nothing was
waiting, exits zero, and has still nudged anything that was parked. `Echo` is
honoured, so a password or a code is not printed into a terminal, a scrollback
buffer, or a ticket. An operator who gives up tells the broker rather than
dropping the connection, because a dropped connection reads as a network fault
and leaves the carrier waiting out its own timeout.

The command is **ADMINISTRATOR**-level: whoever holds it can answer a password
prompt from a host the broker logs into, which is as privileged as the
carrier's own credentials. It is registered only when a carrier could ever ask,
so an ordinary broker does not carry the surface at all.

`CommandFinishLogin` is 70000, HTCondor's retired password-daemon block
(`//#define PW_BASE 70000 /* Not used */`, commented out in
`condor_commands.h`). Reusing a reserved-but-idle range keeps it clear of every
live command while staying inside the historical numbering — the same move
htcondordb made with the retired transfer-daemon block at 74000, and a
different block, so the two do not collide with each other.

### 6.8 Configuration

| Knob | Meaning |
|---|---|
| `CCB_OUTBOUND_NEXT_HOP` / `CCB_CARRIER_LISTEN` | `ssh://[user@]host[:port]` selects this carrier. Which knob decides the role, as for every other carrier (§5.5). |
| `CCB_CARRIER_SSH_USER` | Login name, when the address does not carry one. |
| `CCB_CARRIER_SSH_KNOWN_HOSTS` | Comma-separated `known_hosts` files. Required, unless the keys are given inline. |
| `CCB_CARRIER_SSH_HOST_KEY` | `known_hosts` lines inline, comma-separated, for a broker with no durable filesystem. A line contains spaces, which is why the separator is a comma. |
| `CCB_CARRIER_SSH_IDENTITY` | Private keys to offer, in order. |
| `CCB_CARRIER_SSH_AGENT` | Consult `SSH_AUTH_SOCK`. |
| `CCB_CARRIER_SSH_PROXY_JUMP` | Bastion hops, nearest first, comma-separated, as `ssh -J` takes them. Every hop is host-key verified (§6.4). |
| `CCB_CARRIER_SSH_STAGE_BINARY` | A local `htc-ccb` to put on the far host — the zero-touch install. |
| `CCB_CARRIER_SSH_STAGE_BINARY_DIR` | A directory of `htc-ccb-splice-<os>-<arch>` builds, chosen by what the far host reports. Needed for every platform staged onto, including this broker's own (§6.3.2). |
| `CCB_CARRIER_SSH_HELPER_LISTEN` | The address the staged helper accepts connections on, which daemons on that host name as their CCB. Empty leaves the helper's own default (§6.5). |
| `CCB_CARRIER_SSH_REMOTE_DIR` | Where a staged binary goes (default under the login account). |
| `CCB_CARRIER_SSH_COMMAND` | Override what runs on the far host. |
| `CCB_OPERATOR_WAIT` | Seconds an attached administrator waits for a question to arrive (default 120). |

The staged helper reads no configuration of its own; `CCB_CARRIER_SSH_HELPER_LISTEN`
above is the whole of what it is told (§6.5).

One of `CCB_CARRIER_SSH_STAGE_BINARY`, `CCB_CARRIER_SSH_STAGE_BINARY_DIR` or
`CCB_CARRIER_SSH_COMMAND` must be set, unless this `htc-ccb` was built with
`-tags embedremote` and carries a build for the far host: without one of those
there is nothing to run, and the refusal says so at startup rather than on the
first dial.

---

## 7. Package layout (`transport/fstun`)

- `frame.go` — fstun's names for the shared codec in `transport/frame` (types,
  header/CRC encode+decode, partial-frame detection), which the HTTPS carrier
  uses too.
- `seglog.go` — segment writer (append/rotate/reap) and reader (sequential across
  segments, partial-tail tolerant, `ROLL`-following).
- `conn.go` — the `net.Conn`: SYN handshake, DATA read/write, window backpressure,
  ACK/heartbeat emission, FIN/ERROR/close, deadlines.
- `listen.go` / `dial.go` — subdirectory discovery + `Listener`/`Dial`.
- `fstun_test.go` — loopback (same root, both roles in one process): duplex data,
  large transfer forcing rotation+reap, half-close, backpressure stall, torn-tail
  injection, deadline behaviour.

The yamux layer and the cedar dialer hook live outside this package (a thin
`carrier` adapter in htc-ccb) so `fstun` stays a self-contained,
independently-testable FS transport.

## 8. Testing plan

1. **fstun unit** — §7 loopback tests, incl. an injected torn tail and a simulated
   slow reader proving the writer stalls at ≈`Window`.
2. **yamux-over-fstun** — many concurrent streams over one pipe; bulk + ping/pong.
3. **CCB e2e** — the existing tunneling tests (inbound chain/tree, outbound,
   bandwidth, binary-chain) re-run with `CCB_OUTBOUND_NEXT_HOP = fs:<dir>`, proving
   the carrier is transparent to the relay.
4. **NFS soak** (manual) — run the e2e suite with `<root>` on a real NFS mount.
