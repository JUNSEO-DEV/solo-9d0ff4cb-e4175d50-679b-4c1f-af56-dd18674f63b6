"""Disk-backed, memory-bounded retirement lists, one per interface.

A takeover retires the replaced endpoint identity for the rest of the process
life. On an inspection machine that sees frequent address changes the list can
grow without bound if it stays purely in memory, so this module keeps only a
fixed number of the most recently retired identities resident per interface
and spills the full list to a local JSON-lines file. The records API can
therefore still enumerate every retirement of the current run.

The on-disk file is a *runtime* backing store, not durable state:

* every process start truncates/creates the file, so a restart always begins
  with an empty retirement list (the takeovers from a previous process run are
  not remembered);
* each interface gets its own file, so lists are judged independently;
* every write is flushed and ``fsync``-ed before the resolver is allowed to
  switch its served endpoint, so "the old endpoint is recorded" and "the new
  endpoint is served" take effect together. If the write fails the takeover is
  deferred by the caller and the old endpoint is kept until its own scheduled
  expiry at the latest.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

# Identity tuple as produced by ``resolver.Resolved.identity``:
# (instance, host, port, address).
Identity = tuple[str, str, int, str]


class RetirementError(OSError):
    """The retirement list on disk cannot be read or written right now."""


@dataclass(frozen=True)
class RetirementEntry:
    identity: Identity
    retired_at: float  # monotonic clock, matching the rest of the resolver
    recorded_at: str  # wall-clock UTC for human readers

    def to_json(self) -> dict:
        instance, host, port, address = self.identity
        return {
            "instance": instance,
            "host": host,
            "port": port,
            "address": address,
            "retired_at": self.retired_at,
            "recorded_at": self.recorded_at,
        }

    @staticmethod
    def from_json(raw: dict, now_hint: float) -> "RetirementEntry":
        identity = (
            str(raw["instance"]),
            str(raw["host"]),
            int(raw["port"]),
            str(raw["address"]),
        )
        return RetirementEntry(
            identity=identity,
            retired_at=float(raw.get("retired_at", now_hint)),
            recorded_at=str(raw.get("recorded_at", "")),
        )


def _wallclock(monotonic_value: float) -> str:
    delta = monotonic_value - time.monotonic()
    return (
        time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() + delta)) + "Z"
    )


class RetirementStore:
    """Per-interface retirement lists with a fixed resident-memory cap.

    The most recent ``memory_cap`` identities stay in an ordered dictionary
    (oldest first); older entries live only in the JSON-lines file. Membership
    checks therefore hit memory in the steady state and only fall through to a
    disk scan when the identity has spilled, keeping the resident set bounded
    no matter how many takeovers happen during a run.
    """

    def __init__(
        self,
        directory: str,
        memory_cap: int,
        *,
        clock=time.monotonic,
    ) -> None:
        if memory_cap < 1:
            raise ValueError("retirement memory_cap must be at least 1")
        self.directory = directory
        self.memory_cap = memory_cap
        self.clock = clock
        self._lock = threading.RLock()
        # interface id -> ordered dict of the newest resident identities
        self._resident: dict[str, "OrderedDict[Identity, RetirementEntry]"] = {}
        self._files: dict[str, str] = {}
        self._healthy = True
        self._last_error: str | None = None
        self._corrupt_lines = 0

    # ----------------------------- lifecycle ----------------------------

    def open_interface(self, iface_id: str) -> None:
        """Create/truncate the backing file for one interface.

        Truncation is what guarantees a restart starts from an empty list:
        nothing from a previous process survives on disk.
        """
        path = self._path_for(iface_id)
        try:
            os.makedirs(self.directory, exist_ok=True)
            # 'w' truncates any file left by an earlier process run.
            with open(path, "w", encoding="utf-8"):
                pass
        except OSError as exc:
            self._mark_failure(exc)
            raise RetirementError(
                f"cannot initialise retirement file {path}: {exc.strerror or exc}"
            ) from exc
        with self._lock:
            self._files[iface_id] = path
            self._resident[iface_id] = OrderedDict()
            self._healthy = True
            self._last_error = None

    def close(self) -> None:
        """Best-effort flush; files are opened per operation, nothing to close."""
        with self._lock:
            self._resident.clear()

    def _path_for(self, iface_id: str) -> str:
        # Interface ids are validated by config (``[a-z0-9_-]``), so joining is
        # safe without further sanitisation.
        return os.path.join(self.directory, f"retired-{iface_id}.jsonl")

    # ------------------------------ health ------------------------------

    @property
    def healthy(self) -> bool:
        with self._lock:
            return self._healthy

    def health(self) -> dict:
        with self._lock:
            return {
                "healthy": self._healthy,
                "directory": self.directory,
                "memory_cap": self.memory_cap,
                "resident": {
                    iface_id: len(items)
                    for iface_id, items in sorted(self._resident.items())
                },
                "last_error": self._last_error,
                "corrupt_lines_skipped": self._corrupt_lines,
            }

    def _mark_failure(self, exc: Exception) -> None:
        with self._lock:
            self._healthy = False
            self._last_error = str(getattr(exc, "strerror", None) or exc)

    def _recovered(self) -> None:
        with self._lock:
            if not self._healthy:
                self._healthy = True
                self._last_error = None

    # ---------------------------- membership -----------------------------

    def is_retired(self, iface_id: str, identity: Identity) -> bool:
        """Return whether ``identity`` is on this interface's retirement list.

        Raises :class:`RetirementError` if the backing file has to be consulted
        and cannot be read; the caller treats that as "takeover deferred".
        """
        with self._lock:
            resident = self._resident.get(iface_id)
            if resident is None:
                raise RetirementError(f"unknown interface {iface_id!r}")
            if identity in resident:
                return True
            try:
                on_disk = self._read_disk(iface_id)
            except RetirementError:
                raise
            found = next(
                (entry for entry in on_disk if entry.identity == identity), None
            )
            if found is not None:
                # Spilled identity is touched again: bring it back into the
                # resident window, evicting the current oldest resident.
                self._admit(iface_id, found)
            return found is not None

    def retire(self, iface_id: str, identity: Identity, now: float | None = None) -> None:
        """Durably record one retirement.

        The disk append is flushed and synced before this returns, so a caller
        that only switches its served state after a successful call makes the
        retirement and the takeover take effect together.
        """
        if now is None:
            now = self.clock()
        entry = RetirementEntry(
            identity=identity, retired_at=now, recorded_at=_wallclock(now)
        )
        path = self._files.get(iface_id)
        if path is None:
            raise RetirementError(f"unknown interface {iface_id!r}")
        line = json.dumps(entry.to_json(), sort_keys=True) + "\n"
        try:
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            self._mark_failure(exc)
            raise RetirementError(
                f"cannot write retirement file {path}: {exc.strerror or exc}"
            ) from exc
        with self._lock:
            self._recovered()
            self._admit(iface_id, entry)

    def _admit(self, iface_id: str, entry: RetirementEntry) -> None:
        resident = self._resident[iface_id]
        existing = resident.pop(entry.identity, None)
        resident[entry.identity] = existing or entry
        while len(resident) > self.memory_cap:
            resident.popitem(last=False)

    # ------------------------------ listing ------------------------------

    def list_all(self, iface_id: str) -> list[RetirementEntry]:
        """Every retirement of the current run for one interface.

        The disk file is the source of truth for the full list; resident
        entries that somehow are not on disk (they never are in practice,
        since admission follows a successful write) are merged in.
        """
        with self._lock:
            on_disk = self._read_disk(iface_id)
            merged: "OrderedDict[Identity, RetirementEntry]" = OrderedDict(
                (entry.identity, entry) for entry in on_disk
            )
            for identity, entry in self._resident.get(iface_id, OrderedDict()).items():
                merged.setdefault(identity, entry)
            return list(merged.values())

    def resident_identities(self, iface_id: str) -> list[Identity]:
        with self._lock:
            return list(self._resident.get(iface_id, OrderedDict()).keys())

    def resident_entries(self, iface_id: str) -> list[RetirementEntry]:
        """Entries currently held in memory (no disk read)."""
        with self._lock:
            return list(self._resident.get(iface_id, OrderedDict()).values())

    def _read_disk(self, iface_id: str) -> list[RetirementEntry]:
        path = self._files.get(iface_id)
        if path is None:
            raise RetirementError(f"unknown interface {iface_id!r}")
        entries: list[RetirementEntry] = []
        try:
            with open(path, "r", encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw = json.loads(line)
                        entries.append(RetirementEntry.from_json(raw, self.clock()))
                    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                        # A partially written trailing line must not make the
                        # whole list unreadable; count it and carry on.
                        self._corrupt_lines += 1
        except OSError as exc:
            self._mark_failure(exc)
            raise RetirementError(
                f"cannot read retirement file {path}: {exc.strerror or exc}"
            ) from exc
        self._recovered()
        return entries
