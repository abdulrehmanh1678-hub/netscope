"""Host discovery across a network range.

Two discovery methods are offered:

``icmp``
    Runs the operating system's ``ping`` command once per host. This avoids
    needing raw-socket privileges while still sending real ICMP echo
    requests.
``tcp``
    Tries a TCP connection to a few common ports. A host counts as up if
    any port answers, even with a reset, because a reset still proves
    something is listening at that address. Useful where ICMP is blocked.
"""

from __future__ import annotations

import errno
import platform
import re
import socket
import subprocess
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from netscope.targets import expand_network

DEFAULT_TCP_PORTS: tuple[int, ...] = (80, 443, 22, 445, 3389)
_ANSWERED = {0, errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", -1)}
_RTT_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)


@dataclass
class HostResult:
    """Whether one address responded, and how quickly."""

    address: str
    alive: bool
    rtt_ms: float | None = None
    hostname: str | None = None


@dataclass
class SweepReport:
    """The outcome of a sweep across a range of addresses."""

    network: str
    method: str
    duration_s: float
    hosts_scanned: int
    results: list[HostResult] = field(default_factory=list)

    @property
    def alive(self) -> list[HostResult]:
        """Only the hosts that responded."""
        return [r for r in self.results if r.alive]


def ping_command(address: str, timeout: float, system: str | None = None) -> list[str]:
    """Build a single-echo ``ping`` command line for the current platform."""
    system = (system or platform.system()).lower()
    if system == "windows":
        return ["ping", "-n", "1", "-w", str(max(1, int(timeout * 1000))), address]
    if system == "darwin":
        # macOS: -W is in milliseconds.
        return ["ping", "-c", "1", "-W", str(max(1, int(timeout * 1000))), address]
    # Linux and the BSDs: -W is in whole seconds.
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout))), address]


def icmp_ping(address: str, timeout: float = 1.0) -> HostResult:
    """Ping ``address`` once with the system ``ping`` utility."""
    try:
        proc = subprocess.run(
            ping_command(address, timeout),
            capture_output=True,
            text=True,
            timeout=timeout + 2,
            check=False,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return HostResult(address, False)
    if proc.returncode != 0:
        return HostResult(address, False)
    match = _RTT_RE.search(proc.stdout)
    rtt = float(match.group(1)) if match else None
    return HostResult(address, True, rtt)


def tcp_ping(
    address: str,
    timeout: float = 1.0,
    ports: Sequence[int] = DEFAULT_TCP_PORTS,
) -> HostResult:
    """Consider ``address`` alive if any of ``ports`` accepts or refuses a connection."""
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        start = time.perf_counter()
        try:
            code = sock.connect_ex((address, port))
        except OSError:
            continue
        finally:
            sock.close()
        if code in _ANSWERED:
            rtt = round((time.perf_counter() - start) * 1000, 2)
            return HostResult(address, True, rtt)
    return HostResult(address, False)


def reverse_dns(address: str) -> str | None:
    """Return the PTR name for ``address`` via the system resolver, if any."""
    try:
        return socket.gethostbyaddr(address)[0]
    except (OSError, UnicodeError):
        return None


def sweep(
    network: str,
    method: str = "icmp",
    timeout: float = 1.0,
    workers: int = 64,
    resolve_names: bool = False,
    max_hosts: int | None = None,
    on_result: Callable[[HostResult], None] | None = None,
) -> SweepReport:
    """Probe every host in ``network`` and report which ones respond."""
    if method not in ("icmp", "tcp"):
        raise ValueError(f"unknown sweep method {method!r}")
    hosts = expand_network(network) if max_hosts is None else expand_network(network, max_hosts)
    probe = icmp_ping if method == "icmp" else tcp_ping
    t0 = time.perf_counter()
    results: list[HostResult] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(hosts)))) as pool:
        futures = [pool.submit(probe, host, timeout) for host in hosts]
        for future in futures:
            result = future.result()
            if result.alive and resolve_names:
                result.hostname = reverse_dns(result.address)
            results.append(result)
            if on_result is not None:
                on_result(result)
    return SweepReport(
        network=network,
        method=method,
        duration_s=round(time.perf_counter() - t0, 3),
        hosts_scanned=len(hosts),
        results=results,
    )
