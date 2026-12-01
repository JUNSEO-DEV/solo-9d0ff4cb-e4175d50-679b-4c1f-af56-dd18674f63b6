"""Interface-scoped DNS-SD endpoint resolution.

Behaviour implemented here (and exposed by the HTTP API):

1. PTR, SRV and A records arrive independently, in any order, possibly in
   separate DNS responses. Each record's TTL starts when it is first observed.
   Repeating the same value only extends its expiry forward, never shortens it.
2. An endpoint is complete when, on one interface, the PTR names an instance,
   the SRV for that instance gives a host and port, and the A for that host
   gives a usable IPv4 address. Records from two interfaces are never combined.
3. When the SRV starts pointing at a new host while the new endpoint is still
   incomplete, the old endpoint keeps being answered. It is withdrawn no later
   than the earliest *original* expiry among the old endpoint's own records:
   the deadline is frozen at the last moment the old set was resolvable, so a
   late re-announcement of the old PTR or A cannot extend it.
4. The instant the new endpoint is complete it takes over, even if the old one
   would still have been valid. A takeover is transactional: the candidate must
   not already be retired, the replaced identity must first be durably
   recorded in the per-interface retirement store, and only then does the
   served state change and the replacement event get emitted. If the store
   cannot be written the takeover is deferred: the old endpoint is kept until
   its own scheduled expiry at the latest and the decision is retried on every
   later tick (so disk recovery alone, with no new announcement, completes it).
   A retired identity is never served again on that interface for the rest of
   the process, even with a complete fresh announcement; only a restart clears
   the list. A fresh, complete announcement of a *different* identity can
   still be served.
5. A lapse (the served records expire with no replacement) withdraws the
   endpoint but does not retire the identity, so the same device coming back
   and re-announcing all three records is served again.

The view is a function of stored records and the current time. Mutation
happens in :meth:`InterfaceView.tick`; the registry calls it under a lock.
The retirement store itself is per interface and disk-backed, so the resident
retirement set has a fixed memory cap while the records API can still list
every retirement of the run.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from . import retire as retire_mod
from . import wire


@dataclass(frozen=True)
class Resolved:
    instance: str
    host: str
    port: int
    address: str
    ptr_expiry: float
    srv_expiry: float
    a_expiry: float

    @property
    def identity(self) -> tuple[str, str, int, str]:
        return (self.instance, self.host, self.port, self.address)

    @property
    def endpoint(self) -> dict:
        return {
            "instance": self.instance,
            "host": self.host,
            "port": self.port,
            "address": self.address,
        }

    @property
    def first_expiry(self) -> float:
        return min(self.ptr_expiry, self.srv_expiry, self.a_expiry)


@dataclass
class _Record:
    value: object
    first_seen: float
    expires: float


@dataclass
class InterfaceView:
    """Records and the served answer for one interface (not thread-safe)."""

    iface: object
    clock: object = None  # type: ignore[assignment]
    # Disk-backed, memory-bounded retirement list for this interface. Tests
    # may inject an in-memory double; production wires a RetirementStore.
    retirement: retire_mod.RetirementStore | None = None

    ptr: dict[str, _Record] = field(default_factory=dict)
    srv: dict[str, _Record] = field(default_factory=dict)
    a: dict[str, _Record] = field(default_factory=dict)

    served: Resolved | None = None
    served_at: float | None = None
    # Last moment the previously served endpoint may still be answered while a
    # replacement is incomplete. Frozen when the old set stops resolving.
    hold_until: float | None = None
    # Identities whose durable retirement is still pending because the disk
    # write failed. They must not be served even though the store could not
    # record them yet, and are flushed before any later takeover.
    pending_retirement: set[tuple[str, str, int, str]] = field(default_factory=set)
    # The identity being replaced while its durable record is deferred, kept
    # even if its endpoint expires during the outage so recovery can still
    # record it.
    pending_takeover: tuple[str, str, int, str] | None = None
    exhausted: bool = False
    events: list[dict] = field(default_factory=list)
    # Dedupe keys so a persistent block/defer emits one event, not one per tick.
    _last_blocked: tuple | None = field(default=None, repr=False)
    _last_deferred: tuple | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.clock is None:
            import time

            self.clock = time.monotonic
        self.service = self.iface.service.rstrip(".").lower()
        if self.retirement is None:
            # Standalone construction (unit tests): an ephemeral in-memory
            # double with the same contract as the disk-backed store.
            self.retirement = _MemoryRetirement(clock=self.clock)

    # --------------------------- retirement -----------------------------

    def is_retired(self, identity: tuple[str, str, int, str]) -> bool:
        """Membership including not-yet-durable pending retirements.

        A store read/write failure propagates as RetirementError so the caller
        can defer the takeover instead of guessing.
        """
        assert self.retirement is not None
        if identity in self.pending_retirement:
            return True
        return self.retirement.is_retired(self.iface.id, identity)

    def _flush_pending(self, now: float) -> set:
        """Retry durable recording of identities deferred by a disk failure.

        Returns the identities that became durable on this call.
        """
        assert self.retirement is not None
        flushed: set = set()
        for identity in list(self.pending_retirement):
            self.retirement.retire(self.iface.id, identity, now)
            self.pending_retirement.discard(identity)
            flushed.add(identity)
        return flushed

    def retirement_listing(self) -> dict:
        """Full (disk) and resident (memory) retirement lists for the API."""
        assert self.retirement is not None
        entries = self.retirement.list_all(self.iface.id)
        return self._listing_from_entries(entries)

    def retirement_listing_partial(self) -> dict:
        """Resident-only listing used while the backing file is unreadable."""
        assert self.retirement is not None
        listing = self._listing_from_entries(
            self.retirement.resident_entries(self.iface.id)
        )
        listing["complete"] = False
        return listing

    def _listing_from_entries(self, entries: list) -> dict:
        assert self.retirement is not None
        resident = set(self.retirement.resident_identities(self.iface.id))
        rows = [
            {
                "identity": list(entry.identity),
                "retired_at": _iso(entry.retired_at),
                "recorded_at": entry.recorded_at,
                "in_memory": entry.identity in resident
                or entry.identity in self.pending_retirement,
                "durable": entry.identity not in self.pending_retirement,
            }
            for entry in entries
        ]
        pending = [list(identity) for identity in sorted(self.pending_retirement)]
        health = dict(self.retirement.health())
        # An unflushed write means the durable copy is behind, even if a
        # later read succeeded and cleared the store's own error latch.
        if pending:
            health["healthy"] = False
            health.setdefault(
                "last_error", "retirement write pending; durable copy not yet updated"
            )
        return {
            "retired": rows,
            "total": len(rows),
            "in_memory": sum(1 for row in rows if row["in_memory"]),
            "memory_cap": self.retirement.memory_cap,
            "pending_disk_writes": pending,
            "complete": True,
            "store": health,
        }

    # ------------------------------ input --------------------------------

    def route(self, message: wire.Message, received_at: float | None = None) -> bool:
        """Consume one parsed DNS response. Returns True if anything changed."""
        if not message.is_response or message.rcode != wire.RCODE_NOERROR:
            return False
        now = self._now(received_at)
        changed = False
        # Glue first: mDNS commonly puts SRV/A in the additional section while
        # the answer carries the PTR, and one packet should resolve in one pass.
        for section in (message.additional, message.answers, message.authority):
            for record in section:
                if record.rclass != wire.CLASS_IN:
                    continue
                if record.rtype == wire.TYPE_PTR:
                    changed |= self._observe_ptr(record, now)
                elif record.rtype == wire.TYPE_SRV:
                    changed |= self._observe_srv(record, now)
                elif record.rtype == wire.TYPE_A:
                    changed |= self._observe_a(record, now)
        if changed and self.exhausted:
            # The device is announcing again; leave "expired" and probe for a
            # complete set. The retirement store prevents a stale
            # re-announcement from resurrecting a replaced endpoint.
            self.exhausted = False
        return changed

    def _observe_ptr(self, record: wire.Record, now: float) -> bool:
        if record.name.rstrip(".").lower() != self.service:
            return False
        target = str(record.data).rstrip(".").lower()
        if wire.instance_host(target, self.service) is None:
            return False
        return self._refresh(self.ptr, self.service, target, now, record.ttl)

    def _observe_srv(self, record: wire.Record, now: float) -> bool:
        instance = record.name.rstrip(".").lower()
        if wire.instance_host(instance, self.service) is None:
            return False
        srv = record.data
        if not isinstance(srv, wire.SrvData):
            return False
        target = srv.target.rstrip(".").lower()
        if target in ("", ".") or srv.port == 0:
            # RFC 2782: target "." means the service is not available; port 0
            # likewise cannot be connected to, so the SRV stops being usable.
            return self._drop(self.srv, instance)
        if not 0 < srv.port <= 65535:
            return False
        return self._refresh(self.srv, instance, (target, srv.port), now, record.ttl)

    def _observe_a(self, record: wire.Record, now: float) -> bool:
        owner = record.name.rstrip(".").lower()
        try:
            address = ipaddress.IPv4Address(str(record.data))
        except ValueError:
            return False
        if (
            address.is_unspecified
            or address.is_loopback
            or address.is_multicast
            or address.is_link_local
        ):
            # Never a diagnostic endpoint on the isolated inspection networks.
            return False
        if not (address.is_private or address.is_global):
            return False
        return self._refresh(self.a, owner, str(address), now, record.ttl)

    def _refresh(
        self, table: dict[str, _Record], name: str, value: object, now: float, ttl: object
    ) -> bool:
        try:
            lifetime = int(ttl)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return False
        expires = now + max(0, lifetime)
        current = table.get(name)
        if current is not None and current.value == value and current.expires > now:
            if expires > current.expires:
                current.expires = expires
                return True
            return False
        # A new value, or the same value after a lapse: a fresh lifetime starts.
        table[name] = _Record(value, now, expires)
        return True

    @staticmethod
    def _drop(table: dict[str, _Record], name: str) -> bool:
        return table.pop(name, None) is not None

    def _now(self, value: float | None) -> float:
        return self.clock() if value is None else float(value)

    # ----------------------------- lookup -------------------------------

    @staticmethod
    def _live(table: dict[str, _Record], name: str, now: float) -> _Record | None:
        record = table.get(name)
        if record is None or record.expires <= now:
            return None
        return record

    def ptr_instance(self, now: float) -> str | None:
        record = self._live(self.ptr, self.service, now)
        return str(record.value) if record is not None else None

    def resolve_instance(self, instance: str | None, now: float) -> Resolved | None:
        """Return the complete endpoint for ``instance`` if the PTR names it."""
        if instance is None:
            return None
        pointer = self._live(self.ptr, self.service, now)
        if pointer is None or pointer.value != instance:
            return None
        srv = self._live(self.srv, instance, now)
        if srv is None:
            return None
        host, port = srv.value
        address = self._live(self.a, host, now)
        if address is None:
            return None
        try:
            parsed = ipaddress.IPv4Address(str(address.value))
        except ValueError:
            return None
        resolved = Resolved(
            instance=instance,
            host=host,
            port=port,
            address=str(parsed),
            ptr_expiry=pointer.expires,
            srv_expiry=srv.expires,
            a_expiry=address.expires,
        )
        # Retirement is enforced in tick(), not here: the raw resolution is
        # also used by state()/view() to describe the served endpoint.
        return resolved

    def missing(self, now: float) -> list[dict]:
        """Explain why the named instance is not complete right now."""
        pointer = self._live(self.ptr, self.service, now)
        if pointer is None:
            return [
                {"instance": None, "missing": ["ptr"], "detail": "no live PTR for " + self.service}
            ]
        instance = str(pointer.value)
        srv = self._live(self.srv, instance, now)
        if srv is None:
            return [{"instance": instance, "missing": ["srv"], "detail": "SRV absent or expired"}]
        host, port = srv.value
        missing = []
        if not (isinstance(port, int) and 0 < port <= 65535):
            missing.append("srv-port")
        if self._live(self.a, host, now) is None:
            missing.append("a")
        if not missing:
            return []
        return [
            {
                "instance": instance,
                "host": host,
                "missing": missing,
                "detail": "records present but not usable together",
            }
        ]

    # ---------------------------- decisions -----------------------------

    def tick(self, now: float | None = None) -> dict:
        """Advance the state machine to ``now`` and return the current answer.

        Retirement decisions are made here, under the registry lock, so the
        durable retirement write, the served-endpoint switch and the takeover
        event take effect together. Any :class:`RetirementError` means the disk
        backing store is unavailable: the decision is deferred and retried on
        the next tick (the scheduler ticks even without new datagrams), while
        the previously served endpoint is answered no later than its own
        scheduled expiry.
        """
        now = self._now(now)
        previous = self.served

        # 1. Retry retirements that an earlier disk failure left pending. A
        #    failure here keeps everything deferred; nothing else may proceed.
        try:
            flushed = self._flush_pending(now)
        except retire_mod.RetirementError as exc:
            self._defer(now, "retry pending retirement", exc, previous)
            return self._after_deferred(previous, now)

        current = self.resolve_instance(self.ptr_instance(now), now)

        if current is not None:
            # 2. A retired identity can never be (re)served on this interface
            #    during this process, even with all three records live again.
            #    An identity already queued for retirement does not need a
            #    disk read to be judged retired.
            if current.identity not in self.pending_retirement:
                try:
                    already_retired = self.is_retired(current.identity)
                except retire_mod.RetirementError as exc:
                    self._remember_pending_takeover(previous)
                    self._defer(now, "check candidate retirement", exc, previous)
                    return self._after_deferred(previous, now)
            else:
                already_retired = True
            if already_retired:
                self._block(now, current, previous)
                # The block is final for this candidate; drop any queued
                # takeover for it so a later flush cannot retire pointlessly.
                if self.pending_takeover == current.identity:
                    self.pending_takeover = None
                return self._after_deferred(previous, now)

            if previous is None or previous.identity != current.identity:
                # 3. Transactional takeover. The identity to retire is either
                #    the currently served one or one remembered from a
                #    takeover deferred before the old endpoint expired.
                retiring = self.pending_takeover or (
                    previous.identity if previous is not None else None
                )
                if retiring is not None and retiring not in flushed:
                    try:
                        self.retirement.retire(self.iface.id, retiring, now)
                    except retire_mod.RetirementError as exc:
                        self.pending_retirement.add(retiring)
                        self._remember_pending_takeover(previous)
                        self._defer(now, "record replaced endpoint", exc, previous)
                        return self._after_deferred(previous, now)
                self.pending_takeover = None
                self._take_over(current, now)
            else:
                self.served = current
                # While the set is continuously resolvable the cutoff tracks
                # its scheduled expiries. It freezes as soon as the set stops
                # resolving, so old-record refreshes cannot extend the window.
                self.hold_until = current.first_expiry
            return self.view(now)

        if previous is not None:
            if self.hold_until is not None and now < self.hold_until:
                return self.view(now)
            self._withdraw(now, "previously served endpoint reached its scheduled expiry")
            return self.view(now)

        return self.view(now)

    def _remember_pending_takeover(self, previous: Resolved | None) -> None:
        if previous is not None and self.pending_takeover is None:
            self.pending_takeover = previous.identity

    def _after_deferred(
        self, previous: Resolved | None, now: float
    ) -> dict:
        """Common path while a takeover waits on the retirement store.

        The old endpoint is kept inside its hold window or, once its own
        scheduled expiry is reached, withdrawn normally — it is never held past
        that moment because of a disk outage. Its identity stays queued for
        durable retirement so recovery still records the replacement.
        """
        if previous is not None:
            if self.hold_until is not None and now < self.hold_until:
                return self.view(now)
            self._remember_pending_takeover(previous)
            self._withdraw(
                now, "replacement blocked and old endpoint reached its scheduled expiry"
            )
        return self.view(now)

    def _defer(
        self, now: float, stage: str, exc: Exception, previous: Resolved | None
    ) -> None:
        key = (stage, previous.identity if previous is not None else None)
        if self._last_deferred == key:
            return
        self._last_deferred = key
        self.events.append(
            {
                "at": now,
                "event": "takeover-deferred",
                "stage": stage,
                "detail": str(exc),
                "endpoint": previous.endpoint if previous is not None else None,
            }
        )

    def _block(
        self, now: float, candidate: Resolved, previous: Resolved | None
    ) -> None:
        if self._last_blocked == candidate.identity:
            return
        self._last_blocked = candidate.identity
        self.events.append(
            {
                "at": now,
                "event": "retired-endpoint-blocked",
                "endpoint": candidate.endpoint,
                "detail": "candidate is on the retirement list for this interface",
            }
        )

    def _take_over(self, resolved: Resolved, now: float) -> None:
        previous = self.served
        if previous is not None and previous.identity != resolved.identity:
            # The durable retirement write already succeeded in tick(); drop
            # the records that identified the replaced endpoint so only a full,
            # fresh three-record announcement of another identity can serve.
            self._remove_records(previous, keep=resolved)
            self.events.append(
                {"at": now, "event": "endpoint-replaced", "endpoint": previous.endpoint}
            )
        self._last_blocked = None
        self._last_deferred = None
        self.served = resolved
        self.served_at = now
        self.hold_until = resolved.first_expiry
        self.exhausted = False
        self.events.append(
            {"at": now, "event": "endpoint-took-over", "endpoint": resolved.endpoint}
        )

    def _withdraw(self, now: float, reason: str) -> None:
        """Stop answering because the served endpoint's records lapsed.

        This is a natural expiry, not a replacement: the identity is *not*
        retired, so a device that comes back and re-announces all three records
        (or is reached again after a restart) can be served again. What must
        never happen after a takeover is a fallback to the *replaced* endpoint,
        and that is handled by ``retired`` in :meth:`_take_over`.
        """
        endpoint = self.served.endpoint if self.served is not None else None
        self.served = None
        self.served_at = None
        self.hold_until = None
        self.exhausted = True
        self.events.append(
            {"at": now, "event": "endpoint-withdrawn", "endpoint": endpoint, "reason": reason}
        )

    def _remove_records(self, gone: Resolved, keep: Resolved | None) -> None:
        """Drop the records that identify a replaced endpoint.

        Records still needed by ``keep`` (the endpoint replacing it) are kept.
        The PTR is never dropped: it names the service's instance, not one
        host, and cannot complete an endpoint on its own.
        """
        srv = self.srv.get(gone.instance)
        if srv is not None and srv.value == (gone.host, gone.port):
            shared = (
                keep is not None
                and keep.instance == gone.instance
                and (keep.host, keep.port) == (gone.host, gone.port)
            )
            if not shared:
                del self.srv[gone.instance]
        address = self.a.get(gone.host)
        if address is not None and address.value == gone.address:
            shared = (
                keep is not None
                and keep.host == gone.host
                and keep.address == gone.address
            )
            if not shared:
                del self.a[gone.host]

    # ------------------------------ output ------------------------------

    def state(self, now: float | None = None) -> str:
        now = self._now(now)
        if self.served is not None:
            current = self.resolve_instance(self.ptr_instance(now), now)
            if current is not None and current.identity == self.served.identity:
                return "ready"
            return "holding-previous"
        if self.exhausted:
            return "expired"
        return "pending"

    def view(self, now: float | None = None) -> dict:
        now = self._now(now)
        state = self.state(now)
        remaining = None
        if self.served is not None:
            remaining = {
                "ptr_seconds": round(max(0.0, self.served.ptr_expiry - now), 3),
                "srv_seconds": round(max(0.0, self.served.srv_expiry - now), 3),
                "a_seconds": round(max(0.0, self.served.a_expiry - now), 3),
            }
        endpoint = self.served.endpoint if self.served is not None else None
        return {
            "id": self.iface.id,
            "name": self.iface.name,
            "service": self.service,
            "listen": {
                "address": self.iface.bind_address,
                "port": self.iface.bind_port,
                "interface": self.iface.bind_interface,
            },
            "state": state,
            "connectable": endpoint is not None,
            "ipv4": endpoint["address"] if endpoint else None,
            "port": endpoint["port"] if endpoint else None,
            "endpoint": endpoint,
            "remaining": remaining,
            "hold_until": (
                _iso(self.hold_until) if state == "holding-previous" and self.hold_until else None
            ),
            "pending": self.missing(now) if self.served is None else [],
        }

    def drain_events(self) -> list[dict]:
        events, self.events = self.events, []
        return events

    def records(self, now: float | None = None) -> dict:
        now = self._now(now)

        def rows(table: dict[str, _Record]) -> list[dict]:
            return [
                {
                    "name": name,
                    "value": list(rec.value) if isinstance(rec.value, tuple) else rec.value,
                    "ttl_seconds": round(max(0.0, rec.expires - now), 3),
                    "expires_at": _iso(rec.expires),
                    "expired": rec.expires <= now,
                }
                for name, rec in sorted(table.items())
            ]

        retirement = self.retirement_listing()
        return {
            "id": self.iface.id,
            "records": {"ptr": rows(self.ptr), "srv": rows(self.srv), "a": rows(self.a)},
            "served": self.served.endpoint if self.served is not None else None,
            "state": self.state(now),
            "hold_until": _iso(self.hold_until) if self.hold_until else None,
            "retirement": retirement,
            # Backwards-compatible flat list of every retired identity.
            "retired": [row["identity"] for row in retirement["retired"]],
        }

    def records_partial(self, now: float | None = None) -> dict:
        """Like :meth:`records` but only the resident retirement subset.

        Used when the full on-disk list cannot be read at the moment.
        """
        now = self._now(now)

        def rows(table: dict[str, _Record]) -> list[dict]:
            return [
                {
                    "name": name,
                    "value": list(rec.value) if isinstance(rec.value, tuple) else rec.value,
                    "ttl_seconds": round(max(0.0, rec.expires - now), 3),
                    "expires_at": _iso(rec.expires),
                    "expired": rec.expires <= now,
                }
                for name, rec in sorted(table.items())
            ]

        retirement = self.retirement_listing_partial()
        return {
            "id": self.iface.id,
            "records": {"ptr": rows(self.ptr), "srv": rows(self.srv), "a": rows(self.a)},
            "served": self.served.endpoint if self.served is not None else None,
            "state": self.state(now),
            "hold_until": _iso(self.hold_until) if self.hold_until else None,
            "retirement": retirement,
            "retired": [row["identity"] for row in retirement["retired"]],
        }


class _MemoryRetirement:
    """In-memory stand-in for :class:`retire.RetirementStore` in unit tests.

    Mirrors the store's contract (per-interface membership, a resident cap,
    ``RetirementError`` on simulated failures) without touching the disk, so
    the deterministic offline checks stay socket- and filesystem-free except
    where they explicitly exercise the real store.
    """

    def __init__(self, clock=None, memory_cap: int = 10000):
        import time as _time

        self.clock = clock or _time.monotonic
        self.memory_cap = memory_cap
        self._entries: dict[str, "OrderedDict"] = {}
        # Separate fault switches so tests can model a read-only disk (reads
        # work, writes fail) as well as a full outage (both fail).
        self.fail_read = False
        self.fail_write = False

    @property
    def fail(self) -> bool:
        return self.fail_read and self.fail_write

    @fail.setter
    def fail(self, value: bool) -> None:
        self.fail_read = self.fail_write = bool(value)

    def _bucket(self, iface_id: str):
        from collections import OrderedDict

        return self._entries.setdefault(iface_id, OrderedDict())

    def is_retired(self, iface_id: str, identity) -> bool:
        if self.fail_read:
            raise retire_mod.RetirementError("simulated read failure")
        return identity in self._bucket(iface_id)

    def retire(self, iface_id: str, identity, now: float | None = None) -> None:
        if self.fail_write:
            raise retire_mod.RetirementError("simulated write failure")
        bucket = self._bucket(iface_id)
        bucket.pop(identity, None)
        bucket[identity] = retire_mod.RetirementEntry(
            identity=identity,
            retired_at=self.clock() if now is None else now,
            recorded_at=_iso(self.clock() if now is None else now),
        )
        while len(bucket) > self.memory_cap:
            bucket.popitem(last=False)

    def list_all(self, iface_id: str):
        if self.fail_read:
            raise retire_mod.RetirementError("simulated read failure")
        return list(self._bucket(iface_id).values())

    def resident_identities(self, iface_id: str):
        return list(self._bucket(iface_id).keys())

    def resident_entries(self, iface_id: str):
        return list(self._bucket(iface_id).values())

    def health(self) -> dict:
        return {
            "healthy": not (self.fail_read or self.fail_write),
            "memory_cap": self.memory_cap,
            "in_memory": True,
        }


def _iso(monotonic_deadline: float) -> str:
    """Render a monotonic deadline as wall-clock UTC for human readers."""
    import time

    delta = monotonic_deadline - time.monotonic()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + delta)) + "Z"
