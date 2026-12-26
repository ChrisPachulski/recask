"""Opt-in progress on stderr, with per-stage estimates based on completed work."""
###############
# progress
###############
from __future__ import annotations
import os, sys, time
from typing import Iterable, Iterator, TypeVar

T = TypeVar("T")

def stage(message: str) -> None:
    if os.environ.get("GDYLD_PROGRESS") == "1":
        print(f"[recask] {message}", file=sys.stderr, flush=True)

def track(name: str, results: Iterable[T], total: int) -> Iterator[T]:
    """Preserve result order and avoid flooding logs for large applications."""
    if os.environ.get("GDYLD_PROGRESS") != "1":
        yield from results
        return
    start = last = time.monotonic()
    stage(f"{name} 0/{total}")
    for n, value in enumerate(results, 1):
        now = time.monotonic()
        if n == total or now - last >= 2:
            elapsed = now - start
            eta = f" · about {elapsed*(total-n)/n:.0f}s left in stage" if n < total and n >= 3 else ""
            stage(f"{name} {n}/{total} · {elapsed:.1f}s elapsed{eta}")
            last = now
        yield value
