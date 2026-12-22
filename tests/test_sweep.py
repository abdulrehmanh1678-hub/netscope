import errno
import subprocess
from types import SimpleNamespace

import pytest

from netscope import sweep
from netscope.sweep import icmp_ping, ping_command, tcp_ping


@pytest.mark.parametrize(
    "system, expected",
    [
        ("Linux", ["ping", "-c", "1", "-W", "2", "10.0.0.1"]),
        ("Darwin", ["ping", "-c", "1", "-W", "1500", "10.0.0.1"]),
        ("Windows", ["ping", "-n", "1", "-w", "1500", "10.0.0.1"]),
    ],
)
def test_ping_command(system, expected):
    assert ping_command("10.0.0.1", 1.5, system) == expected


def test_icmp_ping_alive_parses_rtt(monkeypatch):
    out = "64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.481 ms\n"
    monkeypatch.setattr(
        sweep.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=out)
    )
    result = icmp_ping("10.0.0.1")
    assert result.alive and result.rtt_ms == 0.481


def test_icmp_ping_windows_sub_millisecond(monkeypatch):
    out = "Reply from 10.0.0.1: bytes=32 time<1ms TTL=128\n"
    monkeypatch.setattr(
        sweep.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=out)
    )
    assert icmp_ping("10.0.0.1").rtt_ms == 1.0


def test_icmp_ping_dead(monkeypatch):
    monkeypatch.setattr(
        sweep.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="")
    )
    assert not icmp_ping("10.0.0.1").alive


@pytest.mark.parametrize("exc", [FileNotFoundError("ping"), subprocess.TimeoutExpired("ping", 1)])
def test_icmp_ping_errors_count_as_down(monkeypatch, exc):
    def boom(*a, **k):
        raise exc

    monkeypatch.setattr(sweep.subprocess, "run", boom)
    assert not icmp_ping("10.0.0.1").alive


class FakeSocket:
    codes: dict = {}

    def __init__(self, *a, **k):
        pass

    def settimeout(self, t):
        pass

    def connect_ex(self, addr):
        return self.codes.get(addr, errno.ETIMEDOUT)

    def close(self):
        pass


def test_tcp_ping_refused_counts_as_alive(monkeypatch):
    FakeSocket.codes = {("10.0.0.2", 443): errno.ECONNREFUSED}
    monkeypatch.setattr(sweep.socket, "socket", FakeSocket)
    assert tcp_ping("10.0.0.2", ports=(80, 443)).alive


def test_tcp_ping_no_answer(monkeypatch):
    FakeSocket.codes = {}
    monkeypatch.setattr(sweep.socket, "socket", FakeSocket)
    assert not tcp_ping("10.0.0.2", ports=(80, 443)).alive


def test_sweep_collects_results(monkeypatch):
    alive = {"10.0.0.1", "10.0.0.3"}
    monkeypatch.setattr(
        sweep,
        "icmp_ping",
        lambda ip, t: sweep.HostResult(ip, ip in alive, 1.0 if ip in alive else None),
    )
    monkeypatch.setattr(sweep, "reverse_dns", lambda ip: f"host-{ip.rsplit('.', 1)[1]}.lan")
    seen = []
    report = sweep.sweep("10.0.0.0/29", resolve_names=True, on_result=seen.append)
    assert report.hosts_scanned == 6 and len(seen) == 6
    assert [h.address for h in report.alive] == ["10.0.0.1", "10.0.0.3"]
    assert [h.hostname for h in report.alive] == ["host-1.lan", "host-3.lan"]
    assert all(h.hostname is None for h in report.results if not h.alive)


def test_sweep_tcp_method(monkeypatch):
    monkeypatch.setattr(sweep, "tcp_ping", lambda ip, t: sweep.HostResult(ip, True, 2.0))
    report = sweep.sweep("10.0.0.5", method="tcp")
    assert report.method == "tcp" and len(report.alive) == 1


def test_sweep_rejects_unknown_method():
    with pytest.raises(ValueError):
        sweep.sweep("10.0.0.1", method="arp")
