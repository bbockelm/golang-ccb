# Load generator

Drives an htc-ccb broker as a large pool would: thousands of daemons
registered from addresses of their own, access points making requests that the
daemons answer by connecting back, broker restarts, and unwanted traffic. It
builds and starts the broker itself, configured as an outside broker that
requires tokens to register.

Run it on Linux, as an ordinary user: it uses addresses throughout
`127.0.0.0/8`, and htc-ccb refuses to run as root.

```sh
go run ./test/load limits
go run ./test/load pool -targets 5000 -duration 5m -restarts 1
```

Both exit 0 if everything passed, and 1 if not. On a failure the broker's log,
audit journal and configuration are kept, in the directory named.

## `limits`: rate limits and lockouts

Each check starts a broker with one limit set low, has one source exceed it,
and makes sure another source is served throughout.

| Check | Passes if |
|---|---|
| registration, request and connection rates | the source gets its burst and its rate, no more, and is served again a second later |
| registration cap | the cap is held exactly, and a closed registration makes room |
| pending handshake cap | the cap is held exactly, and the source is served once its silent connections close |
| requests to one daemon | the daemon gets its burst and rate, and another daemon is unaffected |
| probe and credential lockouts | the source is locked out, for the configured time however often it retries, and twice as long the next time |
| vouched source | a source holding a registration is not locked out for rejected tokens |
| observe mode, exempt class | nothing is refused |

## `pool`: load, restarts and unwanted traffic

| Flag | Default | |
|---|---|---|
| `-targets`, `-sources` | 1000, 250 | daemons, and the addresses they register from |
| `-nat-share` | 0 | share of the daemons behind one further address |
| `-register-rate` | 500 | registrations a second while starting |
| `-request-rate` | 40 | requests a second, from `-aps` access points |
| `-unknown-share` | 0.17 | share of requests for a ccbid nothing is registered under |
| `-fresh-share` | 0.5 | share of requests that authenticate anew; the rest resume a session |
| `-duration` | 1m | how long to hold the load |
| `-restarts`, `-down`, `-kill` | 0 | restart the broker that many times, left down that long, with SIGKILL |
| `-reconnect`, `-jitter` | 1m, 0 | a daemon's wait before registering again. HTCondor's daemons wait `CCB_RECONNECT_TIME`, 60 seconds, with no jitter, so they all return at once |
| `-attack` | | unwanted traffic, as `garbage=50,badtoken=20,idle=10,flood=100` attempts a second, from `-attackers` addresses |
| `-config KEY=VALUE` | | broker configuration; may be repeated |
| `-gomemlimit` | | the broker's `GOMEMLIMIT` |
| `-json` | | write the results to a file |

A run fails if the broker drops a registration under steady load, if more than
`-max-failed` (0.2%) of requests to registered daemons fail, or if a daemon
does not come back under its ccbid after a restart.

The broker and the generator each need a descriptor for every daemon, and
together took about 100 KiB of memory for each.

## A broker already running

```sh
load pool -broker ccb.example.org:9618 -token-file token -targets 200 -duration 10m
```

The daemons and access points then use the host's own address, and the
connections back stay inside the process, so this can run in many batch jobs
at once to load one broker from many networks. `-restarts`, `-attack` and
`-config` are refused: they are for a broker the generator started. Use a
broker set up for the purpose, with a signing key of its own.
