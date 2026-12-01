# Diagnostic analyser endpoint discovery

When the analyser ("诊断仪") is replaced, the inspection machine ("巡检机")
must know, **per network port**, which `IPv4:port` is currently safe to connect
to. This service listens to DNS-SD responses on one UDP socket per simulated
isolated network, correlates PTR / SRV / A records that may arrive
independently, and exposes the result through a read-only HTTP API.

- Pure Python standard library (3.10+); no third-party packages.
- One process, one socket per interface, one lock over all state.
- Read-only: it never crafts or sends DNS queries/answers to the devices.

## What it guarantees

1. **Per interface only.** An endpoint is built from records received on a
   single interface. Two interfaces may carry the *same* service and instance
   name; their records are never merged. The receiver also checks each
   datagram's source address against the interface's `allowed_sources` CIDR
   before storing anything, and each socket binds its own address (optionally
   `SO_BINDTODEVICE` on a named NIC).
2. **All three records required.** PTR (service → instance), SRV (instance →
   host:port) and A (host → IPv4) must be present and live *together* before a
   port is reported connectable. PTR-only, PTR+SRV and SRV+A-only states are
   reported as incomplete, with the missing record named.
3. **Independent arrival.** Each record's TTL starts when it is first
   observed. Repeated identical announcements only extend that expiry forward.
   A different value for the same record name replaces it immediately.
4. **Safe SRV change.** When the SRV starts pointing at a new host while the
   new endpoint is incomplete, the old endpoint keeps being answered. The
   deadline is the earliest *original* expiry among the old endpoint's own
   records, frozen at the moment the old set stopped resolving, so a late
   re-announcement of the old PTR/A cannot extend the fallback window. The API
   exposes it as `hold_until`.
5. **Takeover is final (no rollback), transactional and disk-backed.** As
   soon as the new endpoint has all three records it replaces the old one,
   even if the old one would still have been valid. A takeover is
   transactional: the candidate must not already be retired, the replaced
   identity must first be durably appended to that interface's retirement
   list on local disk (flushed and `fsync`-ed), and only then does the served
   state switch and the `endpoint-replaced` event get emitted. If the disk
   write fails the takeover is **deferred**: the old endpoint keeps being
   answered until its own scheduled expiry at the latest, the unflushed
   identity is held as a pending write, and the scheduler retries the decision
   on every tick — so disk recovery alone, with no new announcement, completes
   the takeover. A retired identity is never served again on that interface
   for the life of the process even if it re-announces all three records
   (the API emits `retired-endpoint-blocked`); only a restart clears the list.
6. **Bounded memory, full list on disk.** Frequent address changes would make
   an in-memory retirement set grow without bound, so each interface keeps a
   fixed number (`retirement.memory_cap`) of the most recently retired
   identities resident and spills the complete list to one JSON-lines file per
   interface under `retirement.directory`. Membership checks stay O(1) in the
   steady state (disk is only consulted for spilled identities), while the
   records API always returns the full list of the current run. The files are
   runtime state, not durable storage: every process start truncates them, so
   a restart begins with an empty list. In the container the directory is a
   tmpfs mount, making that property explicit.

## State names

| `state`            | meaning                                                                 |
|--------------------|-------------------------------------------------------------------------|
| `pending`          | no complete endpoint has been served yet for the current announcement |
| `ready`            | all three records live and agreeing; `endpoint` is connectable           |
| `holding-previous` | SRV/PTR moved; new endpoint incomplete; old endpoint still returned      |
| `expired`          | the served endpoint's records lapsed; nothing is returned               |

## API

| Method & path                    | Purpose                                              |
|----------------------------------|------------------------------------------------------|
| `GET /healthz`                   | liveness                                             |
| `GET /v1/interfaces`             | per-interface state, endpoint, remaining TTLs, traffic |
| `GET /v1/interfaces/{id}`        | one interface                                        |
| `GET /v1/interfaces/{id}/records`| raw PTR/SRV/A tables with TTLs and expiry times, plus the full disk-backed retirement list |
| `GET /v1/interfaces/{id}/events?limit=N` | lifecycle events for one interface          |
| `GET /v1/endpoints`              | compact `{interface_id: endpoint or null}` map       |
| `GET /v1/events?limit=N`         | global event log                                     |

The retirement block in the records response carries `total` (every
retirement of this run, read from disk), `in_memory` (how many of those are
resident, never above `memory_cap`), per-row `in_memory`/`durable` flags, any
`pending_disk_writes` held over a disk outage, and the store's health. If the
backing file cannot be read at that moment the response degrades to the
resident subset with `"complete": false` and a `read_error` explaining the
gap. The lifecycle events relevant to takeover are `endpoint-replaced` /
`endpoint-took-over` (emitted together once the durable write succeeds),
`takeover-deferred` (a disk read/write failure is holding the decision), and
`retired-endpoint-blocked` (a complete announcement matched an identity that
is already retired on that interface).

Everything is a `GET`; other methods return `405`. Unknown interfaces and paths
return `404`, bad query values `400`. Example:

```console
$ curl -s http://127.0.0.1:8678/v1/endpoints | jq .
{
  "connectable": {
    "net_a": {"instance": "diag-01._diag._tcp.local", "host": "diag-01.local",
               "port": 1883, "address": "10.10.0.21"},
    "net_b": {"instance": "diag-01._diag._tcp.local", "host": "diag-01.local",
               "port": 1883, "address": "10.20.0.21"}
  },
  "interfaces": [ ... ]
}
```

## Configuration

`config/discovery.json` (override with `--config` or `$DISCOVERY_CONFIG`). Every
interface needs a unique `id`, the DNS-SD `service` to follow, and a `listen`
block. `listen.address`/`port` is the UDP socket for that network; `interface`
optionally binds the socket to a NIC (useful on a real machine with one NIC per
network); `allowed_sources` is mandatory and must be a non-empty CIDR list —
an unrestricted receiver cannot keep two networks apart. Startup fails loudly
on unknown keys, duplicate binds, invalid names or overlaps.

The bundled file simulates two isolated networks as two loopback sockets:

```
net_a  udp 127.0.0.1:15353   allowed_sources 127.0.0.0/8
net_b  udp 127.0.0.1:15354   allowed_sources 127.0.0.0/8
```

On a real inspection machine each entry would instead carry its own address,
e.g. `192.0.2.10` / `198.51.100.10`, with the matching `/24` in
`allowed_sources`.

### Retirement store

The optional top-level `retirement` block controls the disk-backed lists:

```json
"retirement": {
  "directory": "/var/lib/discovery/retirement",
  "memory_cap": 4
}
```

* `directory` — one JSON-lines file per interface
  (`retired-<interface-id>.jsonl`) is created and truncated there at startup.
  Defaults to `data/retirement` next to the project for local runs; override
  with the `DISCOVERY_RETENTION_DIR` environment variable or this key.
* `memory_cap` — fixed number of the most recently retired identities kept
  resident per interface (1..10000, default 64). Everything older stays on
  disk only; the resident count never exceeds the cap regardless of how many
  takeovers happen.

Because startup truncates the files, the retirement list is always empty
immediately after a restart. The Compose service mounts the directory as
tmpfs (with the service's non-root uid) so nothing can persist on durable
storage by accident, while keeping the read/write path identical.

## Run

Local (no Docker required):

```console
$ make demo        # starts the service, runs all live checks, stops it
$ make test        # deterministic offline rule checks with a fake clock
$ make check-retirement   # live retirement rules against an already running service
```

Docker Compose (host networking, Linux):

```console
$ docker compose up --build -d
$ curl -s http://127.0.0.1:8678/healthz
$ python3 sim/device.py --source 127.0.0.1 --target 127.0.0.1 --port 15353 \
      --instance diag-01 --address 10.10.0.21 \
      --phase 0:ptr:ptr --phase 0.3:srv:srv --phase 0.6:a:a --ttl 8 --linger 3
$ curl -s http://127.0.0.1:8678/v1/interfaces/net_a | jq '{state,endpoint}'
$ python3 examples/check_live.py          # full acceptance run against the container
$ python3 examples/check_retirement.py    # cap, isolation, disk-fault, restart checks
$ docker compose logs
$ docker compose down
```

`examples/check_retirement.py` drives the new rules through the same HTTP and
UDP interfaces. The `disk` and `restart` scenarios need shell access to the
spill directory and a relaunch command, so pass
`--retirement-dir /var/lib/discovery/retirement --service-cmd python3,-m,app`
when running inside the container (or use the Make targets for local runs).

The compose file uses `network_mode: host`. The two UDP sockets bind
`127.0.0.1:15353` and `127.0.0.1:15354`, standing in for two NICs on an
inspection machine; with Docker's default bridge those ports would be
published onto one container IP and the per-network source filtering (the very
thing being demonstrated) would be lost. On a real machine the service would
instead run with one veth/interface per network and the config would name those
addresses.

## Layout

```
app/wire.py        DNS codec (parse + build for the simulator)
app/config.py      strict config loading
app/retire.py      disk-backed, memory-bounded per-interface retirement store
app/resolver.py    per-interface record store and state machine
app/registry.py    shared state, source filtering, scheduler, event log
app/listener.py    one UDP receiver per interface
app/api.py         read-only HTTP API
app/__main__.py    process wiring and signals
sim/device.py      simulator: timed PTR/SRV/A announcements
examples/verify_offline.py  fake-clock rule checks (incl. disk-fault and cap)
examples/check_live.py      live UDP + HTTP acceptance checks
examples/check_retirement.py live retirement/cap/disk/restart acceptance
examples/run_demo.py        start service, run checks, stop
```
