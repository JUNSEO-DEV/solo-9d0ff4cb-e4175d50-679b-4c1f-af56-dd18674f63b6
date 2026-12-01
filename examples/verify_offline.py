"""Deterministic, socket-free verification of the resolver rules.

Uses a fake monotonic clock so the timing rules ("held until the earliest
original expiry", "no fallback after takeover") are checked exactly instead of
being inferred from wall-clock delays.
"""

from __future__ import annotations

import json
import sys

from app import config, resolver, wire

SERVICE = "_diag._tcp.local"


class Clock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_view(service: str = SERVICE, *, cap: int | None = None, retirement=None):
    raw = {
        "interfaces": [
            {
                "id": "lan_a",
                "name": "test",
                "service": service,
                "listen": {
                    "address": "127.0.0.1",
                    "port": 15353,
                    "allowed_sources": ["127.0.0.1/32"],
                },
            }
        ]
    }
    iface = config.parse(raw).interfaces[0]
    clock = Clock()
    if retirement is None:
        retirement = resolver._MemoryRetirement(clock=clock, memory_cap=cap or 10000)
    view = resolver.InterfaceView(iface, clock, retirement=retirement)
    return view, clock


def complete(view, clock, instance: str, host: str, address: str, ttl: int = 60,
             port: int = 1883) -> None:
    view.route(packet([ptr(instance, ttl)]), clock())
    view.route(packet([srv(instance, host, port, ttl)]), clock())
    view.route(packet([a(host, address, ttl)]), clock())
    view.tick(clock())


def packet(records, *, response: bool = True) -> wire.Message:
    message = wire.Message(flags=wire.FLAG_QR if response else 0)
    for name, rtype, ttl, data in records:
        message.answers.append(wire.Record(name, rtype, wire.CLASS_IN, ttl, data))
    return message


def ptr(instance: str, ttl: int):
    return (SERVICE, wire.TYPE_PTR, ttl, instance)


def srv(instance: str, host: str, port: int, ttl: int):
    return (instance, wire.TYPE_SRV, ttl, wire.SrvData(0, 0, port, host))


def a(host: str, address: str, ttl: int):
    return (host, wire.TYPE_A, ttl, address)


class Checks:
    def __init__(self) -> None:
        self.failed = 0
        self.total = 0

    def expect(self, name: str, condition: bool, detail: str = "") -> None:
        self.total += 1
        mark = "ok  " if condition else "FAIL"
        print(f"{mark} {name}" + ("" if condition else f": {detail}"))
        if not condition:
            self.failed += 1


def test_independent_arrival(checks: Checks) -> None:
    print("\n# PTR, SRV and A arrive separately and must all be present")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([ptr(instance, 30)]), clock())
    view.tick(clock())
    checks.expect("PTR only -> incomplete", view.state() == "pending", view.state())
    checks.expect(
        "pending explains the missing SRV",
        view.missing(clock())[0]["missing"] == ["srv"],
        json.dumps(view.missing(clock())),
    )
    view.route(packet([srv(instance, host, 1883, 30)]), clock())
    view.tick(clock())
    checks.expect(
        "PTR + SRV -> still incomplete, missing A",
        view.missing(clock())[0]["missing"] == ["a"],
        json.dumps(view.missing(clock())),
    )
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    view.tick(clock())
    checks.expect("all three -> complete", view.state() == "ready", view.state())


def test_partial_records_do_not_count(checks: Checks) -> None:
    print("\n# Records for an unrelated name do not complete the endpoint")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([ptr(instance, 30)]), clock())
    view.route(packet([srv("other." + SERVICE, host, 1883, 30)]), clock())
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    view.tick(clock())
    checks.expect(
        "SRV for another instance does not complete dev1",
        view.state() == "pending",
        view.state(),
    )
    view.route(packet([srv(instance, host, 1883, 30)]), clock())
    view.tick(clock())
    checks.expect("matching SRV completes it", view.state() == "ready", view.state())


def test_hold_and_cutoff(checks: Checks) -> None:
    print("\n# Old endpoint held until its own earliest original expiry")
    view, clock = make_view()
    instance, host, new_host = "dev1." + SERVICE, "dev1.local", "dev2.local"
    view.route(packet([ptr(instance, 20)]), clock())
    view.route(packet([srv(instance, host, 1883, 20)]), clock())
    view.route(packet([a(host, "10.1.0.2", 20)]), clock())
    view.tick(clock())
    checks.expect("old endpoint ready at t=0", view.state() == "ready", view.state())
    clock.advance(5)
    # The SRV moves to the new host; the new endpoint has no A yet.
    view.route(packet([srv(instance, new_host, 1883, 60)]), clock())
    view.tick(clock())
    checks.expect(
        "old endpoint still served while the move is incomplete",
        view.state() == "holding-previous" and view.served.address == "10.1.0.2",
        view.state(),
    )
    cutoff = view.hold_until
    checks.expect("hold deadline is the old records' original expiry", cutoff == 1020.0, str(cutoff))
    clock.advance(10)
    # Re-announcing the old A must not extend the frozen deadline.
    view.route(packet([a(host, "10.1.0.2", 60)]), clock())
    view.tick(clock())
    checks.expect("late old-A refresh does not extend hold_until", view.hold_until == cutoff, str(view.hold_until))
    checks.expect(
        "old endpoint is still served at t=15",
        view.state() == "holding-previous" and view.served.address == "10.1.0.2",
        view.state(),
    )
    clock.advance(5)  # t=20: original expiry reached, new endpoint still missing A
    view.tick(clock())
    checks.expect(
        "held endpoint withdrawn at the original expiry",
        view.state() == "expired" and view.served is None,
        view.state(),
    )


def test_takeover_no_fallback(checks: Checks) -> None:
    print("\n# Takeover is immediate; afterwards there is no fallback")
    view, clock = make_view()
    instance, host, new_host = "dev1." + SERVICE, "dev1.local", "dev2.local"
    view.route(packet([ptr(instance, 60)]), clock())
    view.route(packet([srv(instance, host, 1883, 60)]), clock())
    view.route(packet([a(host, "10.1.0.2", 60)]), clock())
    view.tick(clock())
    clock.advance(5)
    view.route(packet([srv(instance, new_host, 1883, 10)]), clock())
    view.route(packet([a(new_host, "10.1.0.3", 10)]), clock())
    view.tick(clock())
    checks.expect(
        "new endpoint takes over as soon as it is complete",
        view.state() == "ready" and view.served.address == "10.1.0.3",
        view.state(),
    )
    checks.expect("new endpoint's port is used", view.served.port == 1883, str(view.served))
    clock.advance(11)  # new A/SRV (10 s) expired, old PTR/A (60 s) still live
    view.tick(clock())
    checks.expect(
        "after the new records expire there is no endpoint",
        view.state() == "expired" and view.served is None,
        f"{view.state()} {view.served}",
    )
    view.route(packet([a(host, "10.1.0.2", 60)]), clock())
    view.tick(clock())
    checks.expect(
        "the old endpoint does not come back from a stale refresh",
        view.served is None,
        str(view.view()["endpoint"]),
    )


def test_srv_first_then_ptr(checks: Checks) -> None:
    print("\n# SRV may move before PTR; completeness still needs the matching PTR")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([srv(instance, host, 1883, 30)]), clock())
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    view.tick(clock())
    checks.expect(
        "SRV+A without PTR stay incomplete",
        view.state() == "pending" and view.missing(clock())[0]["missing"] == ["ptr"],
        json.dumps(view.missing(clock())),
    )
    view.route(packet([ptr(instance, 30)]), clock())
    view.tick(clock())
    checks.expect("PTR completes the endpoint", view.state() == "ready", view.state())


def test_same_name_on_two_interfaces(checks: Checks) -> None:
    print("\n# Two interfaces with identical names never share records")
    raw = {
        "interfaces": [
            {
                "id": "lan_a",
                "name": "a",
                "service": SERVICE,
                "listen": {"address": "127.0.0.1", "port": 15353, "allowed_sources": ["127.0.0.1/32"]},
            },
            {
                "id": "lan_b",
                "name": "b",
                "service": SERVICE,
                "listen": {"address": "127.0.0.2", "port": 15354, "allowed_sources": ["127.0.0.2/32"]},
            },
        ]
    }
    settings = config.parse(raw)
    clock = Clock()
    views = {iface.id: resolver.InterfaceView(iface, clock) for iface in settings.interfaces}
    instance = "diag-01." + SERVICE
    views["lan_a"].route(packet([ptr(instance, 30)]), clock())
    views["lan_a"].route(packet([srv(instance, "diag-01.local", 1883, 30)]), clock())
    views["lan_a"].route(packet([a("diag-01.local", "10.10.0.21", 30)]), clock())
    views["lan_b"].route(packet([ptr(instance, 30)]), clock())
    views["lan_b"].route(packet([srv(instance, "diag-01.local", 1883, 30)]), clock())
    views["lan_b"].route(packet([a("diag-01.local", "10.20.0.21", 30)]), clock())
    for view in views.values():
        view.tick(clock())
    checks.expect("A resolves to its own address", views["lan_a"].served.address == "10.10.0.21")
    checks.expect("B resolves to its own address", views["lan_b"].served.address == "10.20.0.21")
    checks.expect(
        "views are independent objects",
        views["lan_a"].served.identity != views["lan_b"].served.identity,
    )


def test_source_filter(checks: Checks) -> None:
    print("\n# Source addresses outside an interface's CIDR are rejected")
    iface = config.parse(
        {
            "interfaces": [
                {
                    "id": "lan_a",
                    "name": "a",
                    "service": SERVICE,
                    "listen": {
                        "address": "127.0.0.1",
                        "port": 15353,
                        "allowed_sources": ["127.0.0.1/32"],
                    },
                }
            ]
        }
    ).interfaces[0]
    checks.expect("sender inside the CIDR is accepted", iface.permits_source("127.0.0.1"))
    checks.expect("sender outside the CIDR is rejected", not iface.permits_source("127.0.0.2"))
    checks.expect("garbage source is rejected", not iface.permits_source("not-an-ip"))


def test_ttl_rules(checks: Checks) -> None:
    print("\n# TTL handling")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    first = view.a[host].expires
    clock.advance(10)
    view.route(packet([a(host, "10.1.0.2", 30)]), clock())
    checks.expect("a repeat of the same value extends the expiry", view.a[host].expires > first)
    extended = view.a[host].expires
    view.route(packet([a(host, "10.1.0.2", 5)]), clock())
    checks.expect("a shorter repeat does not shorten it", view.a[host].expires == extended)
    view.route(packet([a(host, "10.1.0.9", 30)]), clock())
    checks.expect(
        "a different value replaces the record",
        view.a[host].value == "10.1.0.9",
        view.a[host].value,
    )


def test_bad_input(checks: Checks) -> None:
    print("\n# Malformed input is ignored, not fatal")
    view, clock = make_view()
    instance, host = "dev1." + SERVICE, "dev1.local"
    view.route(packet([ptr(instance, 30)]), clock())
    view.route(packet([srv(instance, host, 1883, 30)]), clock())
    view.route(packet([a(host, "0.0.0.0", 30)]), clock())
    view.tick(clock())
    checks.expect("unspecified A record is rejected", view.missing(clock())[0]["missing"] == ["a"])
    view.route(packet([a(host, "not-an-ip", 30)]), clock())
    checks.expect("unparsable A value is rejected", host not in view.a or view.a[host].value != "not-an-ip")
    view.route(packet([ptr(instance, 30)], response=False), clock())
    view.tick(clock())
    checks.expect("a query (QR clear) is not ingested as an answer", view.state() == "pending", view.state())
    view.route(packet([srv(instance, host, 0, 30)]), clock())
    checks.expect(
        "SRV with port 0 is rejected and leaves the endpoint incomplete",
        view.state() == "pending" and instance not in view.srv,
        f"{view.state()} {view.srv.get(instance)}",
    )
    view.route(packet([srv(instance, ".", 1883, 30)]), clock())
    checks.expect(
        "SRV target '.' drops the SRV (RFC 2782)",
        instance not in view.srv,
        str(view.srv.get(instance)),
    )


def test_wire(checks: Checks) -> None:
    print("\n# DNS wire codec")
    built = wire.build_records_response(
        [
            wire.Record(SERVICE, wire.TYPE_PTR, wire.CLASS_IN, 120, "dev1." + SERVICE),
            wire.Record("dev1." + SERVICE, wire.TYPE_SRV, wire.CLASS_IN, 120, wire.SrvData(0, 0, 1883, "dev1.local")),
            wire.Record("dev1.local", wire.TYPE_A, wire.CLASS_IN, 120, "10.1.0.2"),
        ]
    )
    parsed = wire.parse(built)
    checks.expect("PTR round-trips", parsed.answers[0].data == "dev1." + SERVICE)
    checks.expect("SRV round-trips", parsed.answers[1].data == wire.SrvData(0, 0, 1883, "dev1.local"))
    checks.expect("A round-trips", parsed.answers[2].data == "10.1.0.2")
    compressed = wire.build_ptr_response(SERVICE, "dev1." + SERVICE, 5)
    checks.expect("compressed names parse", wire.parse(compressed).answers[0].name == SERVICE)
    try:
        wire.parse(b"\x00" * 5)
    except wire.DnsFormatError:
        checks.expect("short packet raises DnsFormatError", True)
    else:
        checks.expect("short packet raises DnsFormatError", False)
    loop = bytearray(b"\x00" * 12)
    loop[0:2] = b"\x00\x01"
    loop[2:4] = b"\x80\x00"
    loop[4:6] = b"\x00\x00"
    loop[6:8] = b"\x00\x01"  # one answer
    loop[12:] = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04\x0a\x00\x00\x01"
    try:
        wire.parse(bytes(loop))
    except wire.DnsFormatError:
        checks.expect("compression-pointer loop is rejected", True)
    else:
        checks.expect("compression-pointer loop is rejected", False)


def test_config(checks: Checks) -> None:
    print("\n# Configuration validation")
    good = {
        "api": {"host": "127.0.0.1", "port": 8678},
        "interfaces": [
            {
                "id": "lan_a",
                "name": "a",
                "service": SERVICE,
                "listen": {"address": "127.0.0.1", "port": 15353, "allowed_sources": ["127.0.0.1/32"]},
            }
        ],
    }
    settings = config.parse(good)
    checks.expect("valid config parses", settings.api_port == 8678)
    cases = {
        "empty interfaces": {**good, "interfaces": []},
        "missing allowed_sources": {
            **good,
            "interfaces": [
                {
                    "id": "lan_a",
                    "name": "a",
                    "service": SERVICE,
                    "listen": {"address": "127.0.0.1", "port": 15353},
                }
            ],
        },
        "duplicate bind": {
            **good,
            "interfaces": [
                good["interfaces"][0],
                {**good["interfaces"][0], "id": "lan_b"},
            ],
        },
        "bad service name": {
            **good,
            "interfaces": [{**good["interfaces"][0], "service": "diag"}],
        },
        "unknown key": {**good, "surprise": 1},
        "api collides with udp": {**good, "api": {"host": "127.0.0.1", "port": 15353}},
    }
    for name, document in cases.items():
        try:
            config.parse(document)
        except config.ConfigError:
            checks.expect(f"rejects {name}", True)
        else:
            checks.expect(f"rejects {name}", False)


def test_retired_identity_blocked_on_reannounce(checks: Checks) -> None:
    print("\n# A retired identity cannot come back on the same interface, even complete")
    view, clock = make_view()
    instance, host, host2 = "dev1." + SERVICE, "dev1.local", "dev2.local"
    complete(view, clock, instance, host, "10.1.0.2")
    checks.expect("first endpoint served", view.served.address == "10.1.0.2", view.state())
    complete(view, clock, instance, host2, "10.1.0.3")
    checks.expect("second endpoint took over", view.served.address == "10.1.0.3", view.state())
    # The replaced identity announces all three records again, fully and valid.
    complete(view, clock, instance, host, "10.1.0.2")
    checks.expect(
        "re-announced retired identity is not served",
        view.served.address == "10.1.0.3",
        str(view.served),
    )
    kinds = [event.get("event") for event in view.events]
    checks.expect(
        "a retired-endpoint-blocked event was emitted",
        "retired-endpoint-blocked" in kinds,
        json.dumps(kinds),
    )
    # A *different* identity is still allowed to take over.
    complete(view, clock, "dev3." + SERVICE, "dev3.local", "10.1.0.4")
    checks.expect(
        "a different identity can still take over",
        view.served.address == "10.1.0.4",
        str(view.served),
    )


def test_memory_cap_spills_to_disk_listing(checks: Checks) -> None:
    print("\n# Resident retirement count is capped; the full list stays queryable")
    from app import retire as retire_mod
    import tempfile

    tmp = tempfile.mkdtemp(prefix="retire-cap-")
    try:
        clock = Clock()
        store = retire_mod.RetirementStore(tmp, memory_cap=3, clock=clock)
        store.open_interface("lan_a")
        iface = config.parse(
            {
                "interfaces": [
                    {
                        "id": "lan_a",
                        "name": "a",
                        "service": SERVICE,
                        "listen": {
                            "address": "127.0.0.1",
                            "port": 15353,
                            "allowed_sources": ["127.0.0.1/32"],
                        },
                    }
                ]
            }
        ).interfaces[0]
        view = resolver.InterfaceView(iface, clock, retirement=store)
        identities = []
        for index in range(6):
            inst = f"dev{index}." + SERVICE
            host = f"dev{index}.local"
            addr = f"10.1.0.{10 + index}"
            complete(view, clock, inst, host, addr, ttl=120)
            identities.append((inst, host, 1883, addr))
        # Six sequential serves => the first five identities are retired; the
        # sixth is the currently served endpoint and is not on the list.
        retired_identities = identities[:-1]
        resident = store.resident_identities("lan_a")
        checks.expect(
            "resident retirement count never exceeds the cap",
            len(resident) == 3,
            str(len(resident)),
        )
        checks.expect(
            "resident window holds the newest three retirements",
            set(resident) == set(retired_identities[-3:]),
            json.dumps(resident),
        )
        all_entries = store.list_all("lan_a")
        checks.expect(
            "the full list still enumerates all five retirements",
            len(all_entries) == 5
            and {e.identity for e in all_entries} == set(retired_identities),
            f"{len(all_entries)} entries",
        )
        # Membership of a spilled identity must still return True (disk scan).
        checks.expect(
            "a spilled, retired identity is still recognised",
            store.is_retired("lan_a", retired_identities[0]),
        )
        payload = view.records(clock())
        checks.expect(
            "records API reports total vs in-memory counts",
            payload["retirement"]["total"] == 5 and payload["retirement"]["in_memory"] == 3,
            json.dumps(payload["retirement"]),
        )
        checks.expect(
            "records API marks every row with its residency",
            all(isinstance(row["in_memory"], bool) for row in payload["retirement"]["retired"]),
        )
        # The JSON-lines file really is on local disk.
        import os

        path = os.path.join(tmp, "retired-lan_a.jsonl")
        with open(path, encoding="utf-8") as handle:
            lines = [line for line in handle.read().splitlines() if line.strip()]
        checks.expect("one durable JSON line per retirement", len(lines) == 5, str(len(lines)))
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def test_disk_failure_defers_and_retry_completes(checks: Checks) -> None:
    print("\n# Disk write failure defers takeover; recovery retries with no new datagram")
    view, clock = make_view()
    store = view.retirement
    instance, host, host2 = "dev1." + SERVICE, "dev1.local", "dev2.local"
    complete(view, clock, instance, host, "10.1.0.2", ttl=40)
    old_identity = view.served.identity
    # Read-only backing store: the candidate check still works, but the
    # durable retirement write fails, so the identity lands in pending writes.
    store.fail_write = True
    complete(view, clock, instance, host2, "10.1.0.3", ttl=40)
    checks.expect(
        "takeover is deferred while the disk write fails: old endpoint kept",
        view.served.identity == old_identity,
        str(view.served),
    )
    kinds = [event.get("event") for event in view.events]
    checks.expect("takeover-deferred event recorded", "takeover-deferred" in kinds, json.dumps(kinds))
    checks.expect(
        "the deferred retirement is held as a pending disk write",
        old_identity in view.pending_retirement,
        json.dumps(list(view.pending_retirement)),
    )
    checks.expect(
        "the pending retirement is exposed by the records API",
        view.records(clock())["retirement"]["pending_disk_writes"]
        == [list(old_identity)],
        json.dumps(view.records(clock())["retirement"]),
    )
    # No new announcements at all: scheduler-style ticks alone must retry.
    store.fail_write = False  # disk recovers
    view.tick(clock())
    checks.expect(
        "a later tick completes the takeover after recovery, without a new packet",
        view.served.address == "10.1.0.3" and not view.pending_retirement,
        f"{view.served} pending={view.pending_retirement}",
    )
    kinds = [event.get("event") for event in view.events]
    checks.expect(
        "endpoint-replaced and endpoint-took-over both fired on recovery",
        "endpoint-replaced" in kinds and "endpoint-took-over" in kinds,
        json.dumps(kinds),
    )
    checks.expect(
        "the old identity is durably retired once the write succeeds",
        store.is_retired("lan_a", old_identity),
    )


def test_full_outage_then_recovery(checks: Checks) -> None:
    print("\n# A full disk outage defers even the candidate check; recovery still completes")
    view, clock = make_view()
    store = view.retirement
    instance, host, host2 = "dev1." + SERVICE, "dev1.local", "dev2.local"
    complete(view, clock, instance, host, "10.1.0.2", ttl=40)
    old_identity = view.served.identity
    store.fail_read = True
    store.fail_write = True
    complete(view, clock, instance, host2, "10.1.0.3", ttl=40)
    checks.expect(
        "with both read and write broken the old endpoint is still served",
        view.served.identity == old_identity,
        str(view.served),
    )
    store.fail_read = False
    store.fail_write = False
    # Scheduler tick only — no new datagram — must close the takeover.
    view.tick(clock())
    checks.expect(
        "recovery tick serves the candidate and durably retires the old one",
        view.served.address == "10.1.0.3"
        and store.is_retired("lan_a", old_identity),
        str(view.served),
    )


def test_deferred_old_endpoint_expires_at_its_own_deadline(checks: Checks) -> None:
    print("\n# While deferred, the old endpoint is kept no later than its original expiry")
    view, clock = make_view()
    store = view.retirement
    instance, host, host2 = "dev1." + SERVICE, "dev1.local", "dev2.local"
    complete(view, clock, instance, host, "10.1.0.2", ttl=10)
    old_identity = view.served.identity
    store.fail = True
    complete(view, clock, instance, host2, "10.1.0.3", ttl=60)
    checks.expect("old endpoint still served just after the failed takeover",
                  view.served.identity == old_identity, str(view.served))
    clock.advance(11)  # past the old endpoint's own 10 s TTL
    view.tick(clock())
    checks.expect(
        "the old endpoint is withdrawn at its scheduled expiry despite the outage",
        view.served is None and view.state() == "expired",
        f"{view.state()} {view.served}",
    )
    checks.expect(
        "the replaced identity is remembered for durable retirement",
        view.pending_takeover == old_identity,
        str(view.pending_takeover),
    )
    store.fail = False
    # The new endpoint remains live and complete; a recovery tick now takes over.
    view.tick(clock())
    checks.expect(
        "after recovery the still-valid new endpoint is served",
        view.served is not None and view.served.address == "10.1.0.3",
        str(view.served),
    )
    checks.expect(
        "the expired old identity was still recorded as retired on recovery",
        store.is_retired("lan_a", old_identity),
    )


def test_restart_starts_with_empty_list(checks: Checks) -> None:
    print("\n# A fresh process starts from an empty retirement list")
    from app import retire as retire_mod
    import tempfile

    tmp = tempfile.mkdtemp(prefix="retire-restart-")
    try:
        clock = Clock()
        first = retire_mod.RetirementStore(tmp, memory_cap=4, clock=clock)
        first.open_interface("lan_a")
        first.retire("lan_a", ("dev1." + SERVICE, "dev1.local", 1883, "10.1.0.2"), clock())
        checks.expect("the first run recorded a retirement",
                      len(first.list_all("lan_a")) == 1)
        # Simulate a process restart: a brand-new store over the same directory.
        second = retire_mod.RetirementStore(tmp, memory_cap=4, clock=clock)
        second.open_interface("lan_a")
        checks.expect(
            "reopening truncates the backing file: empty list after restart",
            second.list_all("lan_a") == [] and second.resident_identities("lan_a") == [],
            json.dumps([e.identity for e in second.list_all("lan_a")]),
        )
        checks.expect(
            "the previously retired identity is not retired after restart",
            not second.is_retired("lan_a", ("dev1." + SERVICE, "dev1.local", 1883, "10.1.0.2")),
        )
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def test_retirement_isolated_per_interface(checks: Checks) -> None:
    print("\n# Retirement on one network port never affects another")
    raw = {
        "interfaces": [
            {
                "id": "lan_a",
                "name": "a",
                "service": SERVICE,
                "listen": {"address": "127.0.0.1", "port": 15353, "allowed_sources": ["127.0.0.1/32"]},
            },
            {
                "id": "lan_b",
                "name": "b",
                "service": SERVICE,
                "listen": {"address": "127.0.0.2", "port": 15354, "allowed_sources": ["127.0.0.2/32"]},
            },
        ]
    }
    settings = config.parse(raw)
    clock = Clock()
    views = {iface.id: resolver.InterfaceView(iface, clock) for iface in settings.interfaces}
    identity = ("diag-01." + SERVICE, "diag-01.local", 1883, "10.10.0.21")
    # Retire the identity on lan_a only by driving a takeover there.
    complete(views["lan_a"], clock, identity[0], identity[1], identity[3])
    complete(views["lan_a"], clock, identity[0], "diag-02.local", "10.10.0.22")
    checks.expect("lan_a retired its first identity",
                  views["lan_a"].is_retired(identity))
    checks.expect(
        "lan_b does not consider lan_a's identity retired",
        not views["lan_b"].is_retired(identity),
    )
    # Same identity complete on lan_b: must be served.
    complete(views["lan_b"], clock, identity[0], identity[1], identity[3])
    checks.expect(
        "the same identity is served on the other interface",
        views["lan_b"].served is not None and views["lan_b"].served.identity == identity,
        str(views["lan_b"].served),
    )


def test_takeover_is_transactional(checks: Checks) -> None:
    print("\n# State change and the retirement record take effect together")
    view, clock = make_view()
    instance, host, host2 = "dev1." + SERVICE, "dev1.local", "dev2.local"
    complete(view, clock, instance, host, "10.1.0.2")
    old_identity = view.served.identity
    store = view.retirement
    store.fail = True
    complete(view, clock, instance, host2, "10.1.0.3")
    checks.expect(
        "on write failure nothing is partially committed: old state unchanged",
        view.served.identity == old_identity,
        str(view.served),
    )
    checks.expect(
        "no endpoint-replaced event exists before the durable write succeeds",
        all(e.get("event") != "endpoint-replaced" for e in view.events),
        json.dumps([e.get("event") for e in view.events]),
    )
    store.fail = False
    view.tick(clock())
    checks.expect(
        "on success the record and the new served state appear together",
        store.is_retired("lan_a", old_identity) and view.served.address == "10.1.0.3",
    )
    kinds = [e.get("event") for e in view.events]
    checks.expect(
        "replacement event is only emitted once, with the takeover",
        kinds.count("endpoint-replaced") == 1,
        json.dumps(kinds),
    )


def main() -> int:
    checks = Checks()
    test_independent_arrival(checks)
    test_partial_records_do_not_count(checks)
    test_hold_and_cutoff(checks)
    test_takeover_no_fallback(checks)
    test_srv_first_then_ptr(checks)
    test_same_name_on_two_interfaces(checks)
    test_source_filter(checks)
    test_ttl_rules(checks)
    test_bad_input(checks)
    test_wire(checks)
    test_config(checks)
    test_retired_identity_blocked_on_reannounce(checks)
    test_memory_cap_spills_to_disk_listing(checks)
    test_disk_failure_defers_and_retry_completes(checks)
    test_full_outage_then_recovery(checks)
    test_deferred_old_endpoint_expires_at_its_own_deadline(checks)
    test_restart_starts_with_empty_list(checks)
    test_retirement_isolated_per_interface(checks)
    test_takeover_is_transactional(checks)
    print(f"\n{checks.total - checks.failed}/{checks.total} checks passed")
    return 1 if checks.failed else 0


if __name__ == "__main__":
    sys.exit(main())
