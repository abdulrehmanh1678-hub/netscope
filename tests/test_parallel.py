import threading
import time

import pytest

from netscope import parallel
from netscope.parallel import allowed_sockets, run_all


def test_results_come_in_order():
    seen = []
    work = lambda n: time.sleep((3 - n) / 100) or n * n  # noqa: E731
    assert run_all(work, [0, 1, 2, 3], 4, seen.append) == [0, 1, 4, 9] == seen
    assert run_all(work, [], 4) == []


def test_an_interruption_drops_what_has_not_started():
    started = []

    def work(n):
        started.append(n)
        time.sleep(0.01)
        return n

    def stop(_):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_all(work, range(1000), 4, stop)
    assert len(started) < 100
    assert not [t for t in threading.enumerate() if t.name.startswith("ThreadPool")]


class Limits:
    """Stands in for the resource module. 256 with no hard limit is what macOS gives a terminal."""

    RLIMIT_NOFILE, RLIM_INFINITY = 7, -1

    def __init__(self, soft, hard, stubborn=False):
        self.soft, self.hard, self.stubborn = soft, hard, stubborn

    def getrlimit(self, _):
        return self.soft, self.hard

    def setrlimit(self, _, limits):
        if self.stubborn:
            raise ValueError("not allowed")
        self.soft = limits[0]


@pytest.mark.parametrize(
    ("limits", "allowed", "soft"),
    [
        (Limits(256, -1), 500, 532),
        (Limits(256, 300), 268, 300),
        (Limits(256, -1, stubborn=True), 224, 256),
        (Limits(10, 10), 1, 10),
        (Limits(1024, 4096), 500, 1024),
        (Limits(-1, -1), 500, -1),
    ],
)
def test_sockets_stay_within_the_limit_on_open_files(monkeypatch, limits, allowed, soft):
    monkeypatch.setattr(parallel, "resource", limits)
    assert (allowed_sockets(500), limits.soft) == (allowed, soft)


def test_windows_has_no_such_limit(monkeypatch):
    monkeypatch.setattr(parallel, "resource", None)
    assert allowed_sockets(500) == 500
