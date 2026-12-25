"""Run many small network probes at once, within what the system allows."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import TypeVar

try:
    import resource
except ImportError:  # Windows, which has no such limit on sockets
    resource = None  # type: ignore[assignment]

Item = TypeVar("Item")
Result = TypeVar("Result")

SPARE_FILES = 32  # for the terminal, the output file, name lookups and Python itself


def run_all(
    work: Callable[[Item], Result],
    items: Sequence[Item],
    workers: int,
    on_result: Callable[[Result], None] | None = None,
) -> list[Result]:
    """Return ``work(item)`` for every item, in order.

    ``on_result`` is called from this thread as the results come in. When something goes wrong,
    Ctrl-C included, the probes that haven't started are dropped.
    """
    results: list[Result] = []
    pool = ThreadPoolExecutor(max_workers=max(1, min(workers, len(items))))
    try:
        for future in [pool.submit(work, item) for item in items]:
            results.append(future.result())
            if on_result is not None:
                on_result(results[-1])
    finally:
        pool.shutdown(cancel_futures=True)
    return results


def allowed_sockets(wanted: int) -> int:
    """How many of ``wanted`` sockets this process may have open, after asking for more if needed.

    macOS starts programs with a limit of 256 open files, and lets them raise it themselves.
    """
    if resource is None:
        return wanted
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    needed = wanted + SPARE_FILES
    if soft != resource.RLIM_INFINITY and soft < needed:
        more = needed if hard == resource.RLIM_INFINITY else min(needed, hard)
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (more, hard))
            soft = more
        except (OSError, ValueError):
            pass
        return max(1, min(wanted, soft - SPARE_FILES))
    return wanted
