# End-to-end test: GlideinWMS glideins through a site proxy

A stock GlideinWMS factory and frontend send glideins to a worker node whose
only route out is a squid proxy. The glideins run `htc-ccb` as configured in
[docs/GLIDEINWMS.md](../../docs/GLIDEINWMS.md) and join the pool through a
`wss://` tunnel. A job submitted on the pool runs on a glidein.

## Containers

| Service | Network | Runs |
|---|---|---|
| `pool` | pub | collector, negotiator, schedd, `htc-ccb` with the carrier on 443 (the CCB host); the test binary |
| `factory` | pub | `glideinwms-factory` (OSG 25 upcoming), unchanged apart from its entry |
| `frontend` | pub | `glideinwms-vofrontend` with the `tunnel` group |
| `site` | pub, hpc | a Condor-C schedd and central manager for the worker |
| `worker` | hpc | a startd; no route to `pub`, no DNS for the pool, `http_proxy` set for jobs |
| `squid` | pub, hpc | allows `CONNECT` to `ccb.pool.test:443`, and HTTP to the factory and frontend web areas |

The `hpc` network is internal.

## Assertions

In order, in `glideinwms_e2e_test.go`:

1. The worker cannot resolve the pool's names or connect to the pool's ports.
2. A job submitted as `alice` is queued.
3. A glidein startd from `E2E_HPC` advertises to the collector with a nested
   CCB contact through the pool's htc-ccb: behind the shared port, or on port
   9619 when the pool's HTCondor is older than 26.3.0.
4. The squid log shows `CONNECT` only to `ccb.pool.test:443`, and the glidein's
   downloads from the factory and frontend.
5. The job completes on the glidein and returns its input.

## Running

The pool's HTCondor must be 26.0.1 or later. Download a release:

```sh
./build-ap-condor.sh --release 26.1.0
docker compose up --build --abort-on-container-exit --exit-code-from pool
docker compose down -v
```

or build one from an HTCondor checkout (about 20 minutes, in a container):

```sh
./build-ap-condor.sh /path/to/htcondor [ref]
```

Before 26.3.0 the schedd follows the glidein's nested contact only while it is
behind a CCB with a port of its own, so `pool.sh` gives the pool's htc-ccb port
9619 and registers the schedd and its shadows with it. From 26.3.0 the schedd
keeps its public address and htc-ccb sits behind the shared port.

A run takes 10–15 minutes after the images are built; most of it is glidein
startup. The exit status is the test's.

To keep the containers up for inspection instead of running the test:

```sh
E2E_NO_TEST=1 docker compose up --build -d
```

Logs worth reading:

| Where | What |
|---|---|
| `pool:/var/log/condor/CcbLog` | the outside broker: carrier sessions, registrations, outbound connections |
| `worker:/var/lib/condor/execute/dir_*/scratch/_condor_stdout`, `_condor_stderr` | the glidein's startup |
| `worker:/var/lib/condor/execute/dir_*/scratch/glide_*/log/CcbLog` | the glidein's broker, with its carrier check |
| `squid:/var/log/squid/access.log` | what crossed the proxy |
| `frontend:/var/log/gwms-frontend/group_tunnel/tunnel.err.log` | glidein requests |
| `factory:/var/log/gwms-factory/server/entry_E2E_HPC_CE/E2E_HPC_CE.err.log` | glidein submission |
