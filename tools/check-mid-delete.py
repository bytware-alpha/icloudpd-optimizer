#!/usr/bin/env python3
"""Exit 0 if both converter lanes are safe to deploy; exit 1 if a delete is mid-flight.

A delete is mid-flight only if the *current process* has a delete_batch_started
that is not yet followed by delete_batch_finished or
per_photo_delete_batch_finished.

A started delete from a previous process that was later recovered with
startup_delete_audit is NOT mid-flight. scan_started is ignored, because a
rolling delete can still be in flight across ordinary scans.

This script must never invert its exit status: 0 means safe, 1 means mid-delete
or usage error. Callers must abort a deploy on any non-zero exit.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Iterable

FINISH_EVENTS = {"delete_batch_finished", "per_photo_delete_batch_finished"}
START_EVENT = "delete_batch_started"
RESTART_AUDIT_EVENT = "startup_delete_audit"


def iter_events(lines: Iterable[str]):
    for line in lines:
        start = line.find("{")
        if start < 0:
            continue
        try:
            obj = json.loads(line[start:])
        except json.JSONDecodeError:
            continue
        event = obj.get("event")
        ts = obj.get("at_unix_seconds")
        if isinstance(event, str):
            yield ts, event


def lane_mid_delete(events) -> bool:
    """Return True if a delete is currently in flight on this lane."""
    in_flight = False
    for _ts, event in events:
        if event == RESTART_AUDIT_EVENT:
            # A new process started and is reconciling any inherited delete.
            in_flight = False
        elif event == START_EVENT:
            in_flight = True
        elif event in FINISH_EVENTS:
            in_flight = False
    return in_flight


def self_test() -> None:
    def evs(*names):
        return list(enumerate(names))

    assert lane_mid_delete(evs("delete_batch_started", "delete_batch_finished")) is False
    assert lane_mid_delete(evs("delete_batch_started", "per_photo_delete_batch_finished")) is False
    assert lane_mid_delete(evs("delete_batch_started")) is True
    assert (
        lane_mid_delete(
            evs("delete_batch_started", "scan_started")
        )
        is True
    ), "ordinary scan_started must not clear an in-flight delete"
    assert (
        lane_mid_delete(
            evs(
                "delete_batch_started",
                "startup_delete_audit",
                "held_delete_reconciled",
            )
        )
        is False
    ), "startup audit after a killed process must not look mid-delete"
    assert (
        lane_mid_delete(
            evs(
                "delete_batch_started",
                "startup_delete_audit",
                "delete_batch_started",
            )
        )
        is True
    )
    assert lane_mid_delete(evs("delete_batch_finished")) is False
    assert lane_mid_delete([]) is False

    # The inverted-guard bug: `if not mid_delete` must be the proceed path.
    # A mid-delete result must be a non-zero process status, never zero.
    mid = lane_mid_delete(evs("delete_batch_started"))
    safe = lane_mid_delete(evs("delete_batch_started", "delete_batch_finished"))
    assert mid is True and safe is False
    # Document the required caller logic (safe => 0, mid => 1).
    assert int(mid) == 1
    assert int(safe) == 0
    print("check-mid-delete self-test ok")


def inspect_log(path: str) -> bool:
    with open(path, "r", errors="replace") as handle:
        return lane_mid_delete(iter_events(handle))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--main-log")
    parser.add_argument("--shared-log")
    args = parser.parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    if not args.main_log or not args.shared_log:
        print("usage: check-mid-delete.py --main-log PATH --shared-log PATH", file=sys.stderr)
        return 1
    main_mid = inspect_log(args.main_log)
    shared_mid = inspect_log(args.shared_log)
    print(f"main_mid_delete={main_mid}")
    print(f"shared_mid_delete={shared_mid}")
    if main_mid or shared_mid:
        print("UNSAFE: a delete is mid-flight; do not deploy", file=sys.stderr)
        return 1
    print("SAFE: neither lane is mid-delete")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
