"""Classic UDP traceroute built on raw sockets.

How it works: a UDP datagram is sent towards a high, unused port with the
IP time-to-live set to 1, then 2, then 3 and so on. Each router that drops
the packet because its TTL hit zero sends back an ICMP *Time Exceeded*
message, revealing its address. When the probe finally reaches the
destination, the closed port makes it answer with ICMP *Port Unreachable*,
which ends the trace.

A router can also answer *Destination Unreachable*, when the host behind it
is down or a filter forbids the way. That ends the trace too, but the
destination was not reached.

Receiving ICMP needs a raw socket, so this module must run with root or
administrator rights (or ``CAP_NET_RAW`` on Linux). It supports IPv4.
"""

from __future__ import annotations

import select
import socket
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from netscope.targets import resolve_host

ICMP_ECHO_REPLY = 0
ICMP_DEST_UNREACHABLE = 3
ICMP_TIME_EXCEEDED = 11
DEFAULT_BASE_PORT = 33434

PORT_UNREACHABLE = 3
#: Why a router on the way can't or won't deliver, by the code of its Destination Unreachable.
REFUSALS = {
    0: "the network is unreachable",
    1: "the host is unreachable",
    4: "the packet is too big",
    5: "the source route failed",
    9: "the network is prohibited",
    10: "the host is prohibited",
    13: "a filter prohibits it",
}


class TracerouteError(Exception):
    """Raised when a trace cannot be run, e.g. without raw-socket rights."""


@dataclass
class Hop:
    """Everything learned about one TTL step of the path."""

    ttl: int
    address: str | None
    hostname: str | None
    rtts_ms: list[float | None] = field(default_factory=list)

    @property
    def best_ms(self) -> float | None:
        """The fastest reply for this hop, or ``None`` if every probe timed out."""
        replies = [r for r in self.rtts_ms if r is not None]
        return min(replies) if replies else None


@dataclass
class TraceReport:
    """The path from this machine to the destination."""

    target: str
    address: str
    reached: bool
    hops: list[Hop] = field(default_factory=list)
    stopped: str | None = None  # what the last router said, if it refused to go on


@dataclass
class IcmpReply:
    """The fields of an ICMP error that matter for matching probes."""

    source: str
    icmp_type: int
    code: int
    orig_dest: str | None
    orig_dest_port: int | None


def parse_icmp_reply(packet: bytes) -> IcmpReply | None:
    """Decode an IPv4 packet carrying an ICMP error about one of our UDP probes.

    ICMP errors quote the IP header and first 8 bytes of the datagram that
    caused them, which lets us read back the UDP destination port and so
    tell which probe the reply belongs to. Returns ``None`` for packets
    that are too short or are not about a UDP datagram.
    """
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if len(packet) < ihl + 8:
        return None
    source = socket.inet_ntoa(packet[12:16])
    icmp_type, code = packet[ihl], packet[ihl + 1]
    if icmp_type not in (ICMP_TIME_EXCEEDED, ICMP_DEST_UNREACHABLE):
        return IcmpReply(source, icmp_type, code, None, None)
    inner = ihl + 8
    if len(packet) < inner + 20:
        return IcmpReply(source, icmp_type, code, None, None)
    inner_ihl = (packet[inner] & 0x0F) * 4
    protocol = packet[inner + 9]
    orig_dest = socket.inet_ntoa(packet[inner + 16 : inner + 20])
    udp = inner + inner_ihl
    if protocol != socket.IPPROTO_UDP or len(packet) < udp + 4:
        return IcmpReply(source, icmp_type, code, orig_dest, None)
    (dest_port,) = struct.unpack("!H", packet[udp + 2 : udp + 4])
    return IcmpReply(source, icmp_type, code, orig_dest, dest_port)


def _wait_readable(sock: socket.socket, timeout: float) -> bool:
    """Block until ``sock`` has data or ``timeout`` seconds pass."""
    if timeout <= 0:
        return False
    ready, _, _ = select.select([sock], [], [], timeout)
    return bool(ready)


def _open_sockets() -> tuple[socket.socket, socket.socket]:
    try:
        recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError as exc:
        raise TracerouteError(
            "traceroute needs raw sockets: run it with sudo (Linux/macOS) or as "
            "Administrator, or grant CAP_NET_RAW to your Python interpreter"
        ) from exc
    send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    return recv_sock, send_sock


def _hostname(address: str) -> str | None:
    try:
        return socket.gethostbyaddr(address)[0]
    except (OSError, UnicodeError):
        return None


def trace(
    target: str,
    max_hops: int = 30,
    timeout: float = 2.0,
    probes: int = 3,
    base_port: int = DEFAULT_BASE_PORT,
    resolve_names: bool = True,
    on_hop: Callable[[Hop], None] | None = None,
    open_sockets: Callable[[], tuple[socket.socket, socket.socket]] = _open_sockets,
) -> TraceReport:
    """Trace the route to ``target`` and return each hop along the way."""
    address = resolve_host(target)
    if ":" in address:
        raise TracerouteError("traceroute currently supports IPv4 destinations only")
    recv_sock, send_sock = open_sockets()
    hops: list[Hop] = []
    reached = False
    stopped: str | None = None
    seq = 0
    try:
        for ttl in range(1, max_hops + 1):
            send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            hop = Hop(ttl=ttl, address=None, hostname=None)
            for _ in range(probes):
                port = base_port + seq
                seq = (seq + 1) % 1000
                sent_at = time.perf_counter()
                try:
                    send_sock.sendto(b"netscope", (address, port))
                except OSError as exc:
                    raise TracerouteError(f"cannot send to {address}: {exc.strerror}") from exc
                reply = _await_reply(recv_sock, address, port, sent_at, timeout)
                if reply is None:
                    hop.rtts_ms.append(None)
                    continue
                icmp, rtt = reply
                hop.rtts_ms.append(round(rtt, 2))
                hop.address = hop.address or icmp.source
                if icmp.icmp_type == ICMP_DEST_UNREACHABLE:
                    if icmp.source == address or icmp.code == PORT_UNREACHABLE:
                        reached = True
                    else:
                        reason = REFUSALS.get(icmp.code, f"unreachable, code {icmp.code}")
                        stopped = f"{icmp.source} says {reason}"
            if hop.address and resolve_names:
                hop.hostname = _hostname(hop.address)
            hops.append(hop)
            if on_hop is not None:
                on_hop(hop)
            if reached or stopped:
                break
    finally:
        recv_sock.close()
        send_sock.close()
    return TraceReport(
        target=target,
        address=address,
        reached=reached,
        hops=hops,
        stopped=None if reached else stopped,
    )


def _await_reply(
    recv_sock: socket.socket,
    address: str,
    port: int,
    sent_at: float,
    timeout: float,
) -> tuple[IcmpReply, float] | None:
    """Wait for the ICMP error that matches the probe sent to ``port``."""
    deadline = sent_at + timeout
    while True:
        remaining = deadline - time.perf_counter()
        if not _wait_readable(recv_sock, remaining):
            return None
        packet, _ = recv_sock.recvfrom(1500)
        received_at = time.perf_counter()
        icmp = parse_icmp_reply(packet)
        if icmp is None or icmp.orig_dest_port != port or icmp.orig_dest != address:
            continue  # unrelated ICMP traffic, keep waiting
        return icmp, (received_at - sent_at) * 1000
