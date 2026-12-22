"""Concurrent TCP connect scanner with service detection and banner grabbing.

A TCP *connect* scan completes the full three-way handshake with each port,
so it needs no special privileges and works on every platform. Each port is
classified as:

``open``
    the handshake completed;
``closed``
    the host answered with a reset (``ECONNREFUSED``);
``filtered``
    no answer before the timeout, usually a firewall silently dropping
    packets.
"""

from __future__ import annotations

import errno
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable

from netscope.services import HTTP_PORTS, service_name
from netscope.targets import resolve_host

OPEN = "open"
CLOSED = "closed"
FILTERED = "filtered"

_REFUSED = {errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", -1)}
_MAX_BANNER = 256


@dataclass
class PortResult:
    """The outcome of probing a single TCP port."""

    port: int
    state: str
    service: str
    banner: str | None = None
    latency_ms: float | None = None


@dataclass
class ScanReport:
    """All results of a scan against one host."""

    target: str
    address: str
    started_at: str
    duration_s: float
    ports_scanned: int
    results: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        """Only the ports found open, in port order."""
        return [r for r in self.results if r.state == OPEN]


def probe_port(
    address: str,
    port: int,
    timeout: float = 1.0,
    grab_banner: bool = False,
) -> PortResult:
    """Attempt a TCP connection to ``address:port`` and classify the port."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    start = time.perf_counter()
    try:
        code = sock.connect_ex((address, port))
        latency = (time.perf_counter() - start) * 1000
        if code == 0:
            banner = _read_banner(sock, address, port, timeout) if grab_banner else None
            return PortResult(port, OPEN, service_name(port), banner, round(latency, 2))
        if code in _REFUSED:
            return PortResult(port, CLOSED, service_name(port), None, round(latency, 2))
        return PortResult(port, FILTERED, service_name(port))
    except (socket.timeout, TimeoutError):
        return PortResult(port, FILTERED, service_name(port))
    except OSError:
        return PortResult(port, FILTERED, service_name(port))
    finally:
        sock.close()


def _read_banner(sock: socket.socket, address: str, port: int, timeout: float) -> str | None:
    """Read whatever the service says first, nudging silent servers with HTTP.

    Services such as SSH, FTP and SMTP greet the client as soon as it
    connects. HTTP servers wait for a request, so known HTTP ports get a
    ``HEAD`` request straight away, and any other port that stays silent
    gets one as a second try.
    """
    sock.settimeout(min(timeout, 2.0))
    request = f"HEAD / HTTP/1.0\r\nHost: {address}\r\nUser-Agent: netscope\r\n\r\n".encode()
    try:
        if port in HTTP_PORTS:
            sock.sendall(request)
            return clean_banner(sock.recv(1024))
        try:
            data = sock.recv(1024)
        except (socket.timeout, TimeoutError):
            data = b""
        if not data:
            sock.sendall(request)
            data = sock.recv(1024)
    except OSError:
        return None
    return clean_banner(data)


def clean_banner(data: bytes) -> str | None:
    """Turn raw bytes from a service into a short, printable one-liner.

    For HTTP responses the status line and ``Server`` header are kept, since
    those identify the software far better than the first raw bytes.
    """
    if not data:
        return None
    text = data.decode("utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return None
    if lines[0].startswith("HTTP/"):
        server = next(
            (line.split(":", 1)[1].strip() for line in lines if line.lower().startswith("server:")),
            None,
        )
        summary = f"{lines[0]} ({server})" if server else lines[0]
    else:
        summary = lines[0]
    printable = "".join(ch if ch.isprintable() else "?" for ch in summary)
    return printable[:_MAX_BANNER] or None


def scan(
    target: str,
    ports: Iterable[int],
    timeout: float = 1.0,
    workers: int = 200,
    grab_banner: bool = False,
    on_result: Callable[[PortResult], None] | None = None,
) -> ScanReport:
    """Scan ``ports`` on ``target`` concurrently and return a :class:`ScanReport`.

    ``on_result`` is called from the main thread as each port finishes,
    which the CLI uses to draw a progress line.
    """
    address = resolve_host(target)
    port_list = list(ports)
    started = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    results: list[PortResult] = []
    workers = max(1, min(workers, len(port_list) or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(probe_port, address, port, timeout, grab_banner) for port in port_list
        ]
        for future in futures:
            result = future.result()
            results.append(result)
            if on_result is not None:
                on_result(result)
    results.sort(key=lambda r: r.port)
    return ScanReport(
        target=target,
        address=address,
        started_at=started.isoformat(timespec="seconds"),
        duration_s=round(time.perf_counter() - t0, 3),
        ports_scanned=len(port_list),
        results=results,
    )
