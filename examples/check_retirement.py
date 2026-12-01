"""Live acceptance checks for the disk-backed retirement rules.

Drives the running service (started by ``docker compose up`` or locally) with
the same UDP simulator and HTTP API the inspection tooling uses. It covers:

* ``cap``      - five sequential takeovers on net_a with ``memory_cap=4``; the
                 resident set stays at the cap while the records API keeps
                 returning the complete on-disk retirement list, and a
                 re-announcement of every retired identity is refused;
* ``isolation``- a takeover on net_a retires an identity that remains fully
                 serviceable on net_b (each port judges independently);
* ``disk``     - with the retirement directory made unwritable, a takeover is
                 deferred (old endpoint kept, ``takeover-deferred`` event);
                 once the directory is writable again the scheduler completes
                 the takeover with no new announcement, and the old endpoint
                 had it lapsed in the meantime is still recorded as retired;
* ``restart``  - after the service process is restarted in place both
                 retirement lists start empty again.

The disk-fault and restart scenarios need shell-level access to the service's
spill directory and process, so they are opt-in via flags; the pure API
scenarios run by default.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

PASS = "PASS"
FAIL = "FAIL"
SERVICE = "_diag._tcp.local"


class Checker:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.passes = 0

    def check(self, name: str, condition: bool, detail: str = "") -> None:
        if condition:
            self.passes += 1
            print(f"{PASS}  {name}")
        else:
            self.failures.append(name)
            print(f"{FAIL}  {name}" + (f"  -- {detail}" if detail else ""))

    def summary(self) -> int:
        total = self.passes + len(self.failures)
        print(f"\n{self.passes}/{total} checks passed")
        if self.failures:
            print("failed: " + ", ".join(self.failures))
            return 1
        return 0


def get(api: str, path: str) -> dict:
    with urllib.request.urlopen(api.rstrip("/") + path, timeout=5) as response:
        return json.load(response)


def wait_for(api: str, path: str, predicate, timeout: float = 10.0,
             interval: float = 0.05):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = get(api, path)
        if predicate(last):
            return last
        time.sleep(interval)
    return last


def device(args: list[str]) -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-u", "-m", "sim.device", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def drain(process: subprocess.Popen) -> str:
    output, _ = process.communicate(timeout=60)
    return output.strip()


def wait_idle(api: str, iface_id: str, timeout: float = 25.0) -> None:
    wait_for(
        api,
        f"/v1/interfaces/{iface_id}",
        lambda payload: not payload["connectable"] and payload["state"] == "expired",
        timeout=timeout,
    )


def announce_full(iface_port: int, instance: str, host: str, address: str, ttl: int = 90):
    """Send one complete PTR+SRV+A announcement (bundled) and wait for exit."""
    process = device(
        [
            "--source", "127.0.0.1", "--target", "127.0.0.1", "--port", str(iface_port),
            "--instance", instance, "--host", host, "--address", address,
            "--ttl", str(ttl), "--bundle", "--linger", "0.2",
        ]
    )
    drain(process)


def scenario_cap(api: str, checker: Checker, cap: int) -> None:
    print(f"\n[scenario] resident cap {cap}; full list stays on disk")
    wait_idle(api, "net_a")
    before = get(api, "/v1/interfaces/net_a/records")["retirement"]
    baseline_total = before["total"]
    baseline = {tuple(row["identity"]): row for row in before["retired"]}
    # Six different identities in sequence; the first five end up retired.
    names = [("r0", "r0.local", "10.10.0.50"),
             ("r1", "r1.local", "10.10.0.51"),
             ("r2", "r2.local", "10.10.0.52"),
             ("r3", "r3.local", "10.10.0.53"),
             ("r4", "r4.local", "10.10.0.54"),
             ("r5", "r5.local", "10.10.0.55")]
    for index, (instance, host, address) in enumerate(names):
        announce_full(15353, instance, host, address)
        wait_for(
            api, "/v1/interfaces/net_a",
            lambda p, a=address: p["endpoint"] is not None
            and p["endpoint"]["address"] == a,
            timeout=5,
        )
    records = get(api, "/v1/interfaces/net_a/records")
    block = records["retirement"]
    new_rows = [
        row for row in block["retired"]
        if tuple(row["identity"]) not in baseline
    ]
    checker.check(
        "the full retirement list is still readable via the records API",
        block["total"] == baseline_total + 5 and len(new_rows) == 5,
        f"total {block['total']} vs baseline {baseline_total}",
    )
    checker.check(
        f"the resident count never exceeds the configured cap of {cap}",
        block["in_memory"] <= cap and block["in_memory"] == cap,
        json.dumps(block["in_memory"]),
    )
    new_in_memory = sum(1 for row in new_rows if row["in_memory"])
    new_spilled = sum(1 for row in new_rows if not row["in_memory"])
    checker.check(
        "newest retirements are resident and older ones spilled to disk",
        new_in_memory == cap and new_spilled == 5 - cap,
        json.dumps([(row["identity"][3], row["in_memory"]) for row in new_rows]),
    )
    status = get(api, "/v1/interfaces/net_a")
    checker.check(
        "the interface status exposes the resident count and store health",
        status["retirement"]["resident"] == cap and status["retirement"]["healthy"],
        json.dumps(status["retirement"]),
    )
    # Every retired identity re-announces completely: none may be served.
    blocked_events_before = [
        e for e in get(api, "/v1/interfaces/net_a/events?limit=200")["events"]
        if e.get("event") == "retired-endpoint-blocked"
    ]
    for instance, host, address in names[:-1]:
        announce_full(15353, instance, host, address, ttl=120)
    time.sleep(1.0)
    after = get(api, "/v1/interfaces/net_a")
    checker.check(
        "no retired identity is re-served even with complete fresh announcements",
        after["endpoint"] is not None and after["endpoint"]["address"] == "10.10.0.55",
        json.dumps(after["endpoint"]),
    )
    blocked_events_after = [
        e for e in get(api, "/v1/interfaces/net_a/events?limit=500")["events"]
        if e.get("event") == "retired-endpoint-blocked"
    ]
    checker.check(
        "each re-announcement produced a retired-endpoint-blocked event",
        len(blocked_events_after) - len(blocked_events_before) == 5,
        f"{len(blocked_events_before)} -> {len(blocked_events_after)}",
    )


def scenario_isolation(api: str, checker: Checker) -> None:
    print("\n[scenario] retirement on net_a does not touch net_b")
    wait_idle(api, "net_a")
    wait_idle(api, "net_b")
    baseline_b = {
        tuple(row["identity"])
        for row in get(api, "/v1/interfaces/net_b/records")["retirement"]["retired"]
    }
    shared_instance, shared_host, shared_address = "iso", "iso.local", "10.30.0.70"
    # Same identity announced complete on both ports.
    announce_full(15353, shared_instance, shared_host, shared_address)
    announce_full(15354, shared_instance, shared_host, shared_address)
    for iface_id in ("net_a", "net_b"):
        wait_for(
            api, f"/v1/interfaces/{iface_id}",
            lambda p: p["endpoint"] is not None
            and p["endpoint"]["address"] == shared_address,
            timeout=5,
        )
    # Take over only on net_a.
    announce_full(15353, "iso-new", "iso-new.local", "10.10.0.71")
    wait_for(
        api, "/v1/interfaces/net_a",
        lambda p: p["endpoint"] is not None and p["endpoint"]["address"] == "10.10.0.71",
        timeout=5,
    )
    records_a = get(api, "/v1/interfaces/net_a/records")
    records_b = get(api, "/v1/interfaces/net_b/records")
    retired_a = {tuple(row["identity"]) for row in records_a["retirement"]["retired"]}
    retired_b = {tuple(row["identity"]) for row in records_b["retirement"]["retired"]}
    identity_tuple = (f"{shared_instance}.{SERVICE}", shared_host, 1883, shared_address)
    checker.check(
        "net_a retired the replaced shared identity",
        identity_tuple in retired_a,
        json.dumps(list(retired_a)),
    )
    checker.check(
        "net_b's retirement list did not grow from net_a's takeover",
        retired_b == baseline_b and identity_tuple not in retired_b,
        f"baseline={sorted(baseline_b)} now={sorted(retired_b)}",
    )
    status_b = get(api, "/v1/interfaces/net_b")
    checker.check(
        "net_b still serves the identity that net_a retired",
        status_b["endpoint"] is not None
        and status_b["endpoint"]["address"] == shared_address,
        json.dumps(status_b["endpoint"]),
    )


def scenario_disk_fault(
    api: str, checker: Checker, directory: str, service_cmd: list[str]
) -> None:
    print("\n[scenario] disk fault defers takeover; recovery completes it unattended")
    if not directory or not service_cmd:
        print("  skipped (needs --retirement-dir and --service-cmd)")
        return
    wait_idle(api, "net_b")
    target = os.path.join(directory, "retired-net_b.jsonl")

    # --- phase 1: read-only backing store (reads work, writes fail) ---------
    announce_full(15354, "fault", "fault.local", "10.20.0.80", ttl=120)
    wait_for(
        api, "/v1/interfaces/net_b",
        lambda p: p["endpoint"] is not None and p["endpoint"]["address"] == "10.20.0.80",
        timeout=5,
    )
    # A read-only file still allows reads; the retirement append is what fails.
    os.chmod(target, 0o400)
    try:
        announce_full(15354, "fault2", "fault2.local", "10.20.0.81", ttl=120)
        # Observe while the fault is still in place: the deferred event must
        # appear and the old endpoint must remain served.
        wait_for(
            api,
            "/v1/interfaces/net_b/events?limit=50",
            lambda payload: any(e.get("event") == "takeover-deferred"
                                for e in payload["events"]),
            timeout=5,
        )
        holding = get(api, "/v1/interfaces/net_b")
        checker.check(
            "write failure defers the takeover; old endpoint kept",
            holding["endpoint"] is not None
            and holding["endpoint"]["address"] == "10.20.0.80",
            json.dumps(holding["endpoint"]),
        )
        events = get(api, "/v1/interfaces/net_b/events?limit=50")["events"]
        checker.check(
            "a takeover-deferred event is visible on the event API",
            any(e.get("event") == "takeover-deferred" for e in events),
            json.dumps([e.get("event") for e in events]),
        )
        records = get(api, "/v1/interfaces/net_b/records")
        # A read-only backing file stays readable: the unflushed identity is
        # the authoritative signal, optionally accompanied by a stored error.
        checker.check(
            "the pending retirement is reported as an unflushed disk write",
            records["retirement"]["pending_disk_writes"]
            and (
                records["retirement"]["store"]["healthy"] is False
                or records["retirement"]["store"]["last_error"]
            ),
            json.dumps(records["retirement"]),
        )
    finally:
        # Only now restore writability; no new announcement is sent afterwards.
        os.chmod(target, 0o600)
    recovered = wait_for(
        api, "/v1/interfaces/net_b",
        lambda p: p["endpoint"] is not None and p["endpoint"]["address"] == "10.20.0.81",
        timeout=8,
    )
    checker.check(
        "scheduler completes the write-only-deferred takeover with no new datagram",
        recovered["endpoint"] is not None
        and recovered["endpoint"]["address"] == "10.20.0.81",
        json.dumps(recovered["endpoint"]),
    )

    # --- phase 2: full outage (read and write both fail) --------------------
    wait_idle(api, "net_b")
    announce_full(15354, "outage", "outage.local", "10.20.0.82", ttl=120)
    wait_for(
        api, "/v1/interfaces/net_b",
        lambda p: p["endpoint"] is not None and p["endpoint"]["address"] == "10.20.0.82",
        timeout=5,
    )
    os.chmod(target, 0o000)
    try:
        announce_full(15354, "outage2", "outage2.local", "10.20.0.83", ttl=120)
        wait_for(
            api,
            "/v1/interfaces/net_b/events?limit=50",
            lambda payload: any(e.get("event") == "takeover-deferred"
                                for e in payload["events"]),
            timeout=5,
        )
        holding = get(api, "/v1/interfaces/net_b")
        checker.check(
            "full outage also keeps the old endpoint instead of guessing",
            holding["endpoint"] is not None
            and holding["endpoint"]["address"] == "10.20.0.82",
            json.dumps(holding["endpoint"]),
        )
        records = get(api, "/v1/interfaces/net_b/records")
        checker.check(
            "the records API degrades to the resident list and flags the read gap",
            records["retirement"].get("complete") is False
            and records["retirement"].get("read_error"),
            json.dumps({k: records["retirement"].get(k)
                        for k in ("complete", "read_error")}),
        )
    finally:
        os.chmod(target, 0o600)
    recovered = wait_for(
        api, "/v1/interfaces/net_b",
        lambda p: p["endpoint"] is not None and p["endpoint"]["address"] == "10.20.0.83",
        timeout=8,
    )
    checker.check(
        "after a full outage the still-valid candidate is served on recovery",
        recovered["endpoint"] is not None
        and recovered["endpoint"]["address"] == "10.20.0.83",
        json.dumps(recovered["endpoint"]),
    )
    records = get(api, "/v1/interfaces/net_b/records")
    retired_addresses = {row["identity"][3] for row in records["retirement"]["retired"]}
    checker.check(
        "every replaced endpoint, including the outage one, is durably recorded",
        {"10.20.0.80", "10.20.0.82"} <= retired_addresses
        and records["retirement"]["store"]["healthy"],
        json.dumps(sorted(retired_addresses)),
    )


def scenario_restart(
    api: str, checker: Checker, service_cmd: list[str], env: dict, directory: str,
    cwd: str,
) -> None:
    print("\n[scenario] restarting the process starts both retirement lists empty")
    if not service_cmd:
        print("  skipped (needs --service-cmd)")
        return
    # Make sure at least one retirement exists before the restart.
    wait_idle(api, "net_a")
    announce_full(15353, "rs1", "rs1.local", "10.10.0.90")
    announce_full(15353, "rs2", "rs2.local", "10.10.0.91")
    wait_for(
        api, "/v1/interfaces/net_a",
        lambda p: p["endpoint"] is not None and p["endpoint"]["address"] == "10.10.0.91",
        timeout=5,
    )
    before = get(api, "/v1/interfaces/net_a/records")
    checker.check("a retirement exists before restart",
                  before["retirement"]["total"] >= 1,
                  json.dumps(before["retirement"]["total"]))
    old = subprocess.run(["pgrep", "-f", "app"], capture_output=True, text=True)
    pids = [int(p) for p in old.stdout.split()]
    if not pids:
        raise SystemExit("could not find the service process to restart")
    os.kill(pids[0], signal.SIGTERM)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            get(api, "/healthz")
        except Exception:
            break
        time.sleep(0.1)
    process = subprocess.Popen(service_cmd, env=env, cwd=cwd,
                               stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 15
        healthy = False
        while time.monotonic() < deadline:
            try:
                if get(api, "/healthz").get("ok"):
                    healthy = True
                    break
            except Exception:
                time.sleep(0.2)
        checker.check("the service is healthy after restart", healthy)
        for iface_id in ("net_a", "net_b"):
            records = get(api, f"/v1/interfaces/{iface_id}/records")
            checker.check(
                f"{iface_id} starts with an empty retirement list after restart",
                records["retirement"]["total"] == 0
                and records["retirement"]["pending_disk_writes"] == [],
                json.dumps(records["retirement"]),
            )
        if directory:
            files = sorted(os.listdir(directory))
            checker.check(
                "the spill files were truncated on startup",
                all(os.path.getsize(os.path.join(directory, name)) == 0 for name in files),
                json.dumps(files),
            )
    finally:
        print(f"(restarted service pid {process.pid} left running)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", default="http://127.0.0.1:8678")
    parser.add_argument("--cap", type=int, default=4)
    parser.add_argument("--retirement-dir", default=os.environ.get("DISCOVERY_RETENTION_DIR", ""))
    parser.add_argument(
        "--service-cmd",
        default="",
        help="shell-less command list, comma separated, used to relaunch the "
        "service for the restart scenario (e.g. 'python3,-m,app')",
    )
    parser.add_argument(
        "--only",
        choices=["cap", "isolation", "disk", "restart"],
        action="append",
        default=None,
    )
    args = parser.parse_args(argv)

    deadline = time.monotonic() + 15
    while True:
        try:
            if get(args.api, "/healthz").get("ok"):
                break
        except Exception:
            if time.monotonic() >= deadline:
                raise SystemExit(f"service at {args.api} did not become healthy")
            time.sleep(0.2)

    service_cmd = [part for part in args.service_cmd.split(",") if part]
    checker = Checker()
    wanted = set(args.only or ["cap", "isolation", "disk", "restart"])
    if "cap" in wanted:
        scenario_cap(args.api, checker, args.cap)
    if "isolation" in wanted:
        scenario_isolation(args.api, checker)
    if "disk" in wanted:
        scenario_disk_fault(args.api, checker, args.retirement_dir, service_cmd)
    if "restart" in wanted:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = dict(os.environ)
        env["PYTHONPATH"] = root + (
            os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
        )
        if args.retirement_dir:
            env["DISCOVERY_RETENTION_DIR"] = args.retirement_dir
        scenario_restart(args.api, checker, service_cmd, env, args.retirement_dir, root)
    return checker.summary()


if __name__ == "__main__":
    sys.exit(main())
