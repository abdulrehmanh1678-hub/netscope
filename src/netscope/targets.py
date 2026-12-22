"""Parsing and resolution of scan targets: hosts, port lists and networks."""

from __future__ import annotations

import ipaddress
import socket

from netscope.services import TOP_PORTS

#: Refuse to expand networks larger than this unless the caller opts in.
DEFAULT_MAX_HOSTS = 4096


class TargetError(ValueError):
    """Raised when a host, port specification or network cannot be parsed."""


def resolve_host(host: str) -> str:
    """Resolve ``host`` to an IPv4 or IPv6 address string.

    IPv4 is preferred when a name has both kinds of record, because most
    of the toolkit (sweeps and traceroute in particular) is IPv4-only.
    """
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise TargetError(f"cannot resolve {host!r}: {exc.strerror}") from exc
    if not infos:
        raise TargetError(f"cannot resolve {host!r}: no addresses returned")
    infos.sort(key=lambda info: 0 if info[0] == socket.AF_INET else 1)
    return str(infos[0][4][0])


def parse_ports(spec: str) -> list[int]:
    """Parse a port specification into a sorted list of unique ports.

    Accepted forms (combinable with commas):

    * ``"80"`` – a single port
    * ``"1-1024"`` – an inclusive range
    * ``"top"`` – the built-in list of common service ports
    * ``"all"`` – every port from 1 to 65535

    >>> parse_ports("22,80,8000-8002")
    [22, 80, 8000, 8001, 8002]
    """
    ports: set[int] = set()
    for raw in spec.split(","):
        part = raw.strip().lower()
        if not part:
            continue
        if part == "top":
            ports.update(TOP_PORTS)
        elif part == "all":
            ports.update(range(1, 65536))
        elif "-" in part:
            start_s, _, end_s = part.partition("-")
            start, end = _to_port(start_s), _to_port(end_s)
            if start > end:
                raise TargetError(f"invalid port range {part!r}: start is after end")
            ports.update(range(start, end + 1))
        else:
            ports.add(_to_port(part))
    if not ports:
        raise TargetError(f"no ports in specification {spec!r}")
    return sorted(ports)


def _to_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise TargetError(f"invalid port {value!r}") from exc
    if not 1 <= port <= 65535:
        raise TargetError(f"port {port} is outside 1-65535")
    return port


def expand_network(spec: str, max_hosts: int = DEFAULT_MAX_HOSTS) -> list[str]:
    """Expand a CIDR block, single address or ``a.b.c.d-e`` range into hosts.

    Network and broadcast addresses are excluded for IPv4 blocks larger
    than /31, matching what ``ipaddress`` considers usable hosts.

    >>> expand_network("192.168.1.0/30")
    ['192.168.1.1', '192.168.1.2']
    """
    spec = spec.strip()
    if "-" in spec and "/" not in spec:
        hosts = _expand_dash_range(spec, max_hosts)
    else:
        try:
            network = ipaddress.ip_network(spec, strict=False)
        except ValueError as exc:
            raise TargetError(f"invalid network {spec!r}: {exc}") from exc
        if network.num_addresses > max_hosts + 2:
            raise TargetError(
                f"{spec} holds {network.num_addresses} addresses, over the limit "
                f"of {max_hosts}; narrow the range or raise --max-hosts"
            )
        if network.num_addresses == 1:
            hosts = [str(network.network_address)]
        else:
            hosts = [str(ip) for ip in network.hosts()]
    if len(hosts) > max_hosts:
        raise TargetError(
            f"{spec} expands to {len(hosts)} hosts, over the limit of {max_hosts}"
        )
    return hosts


def _expand_dash_range(spec: str, max_hosts: int) -> list[str]:
    """Expand ``192.168.1.10-20`` or ``192.168.1.10-192.168.1.20``."""
    start_s, _, end_s = spec.partition("-")
    try:
        start = ipaddress.IPv4Address(start_s.strip())
        end_s = end_s.strip()
        if "." in end_s:
            end = ipaddress.IPv4Address(end_s)
        else:
            end = ipaddress.IPv4Address(f"{start_s.rsplit('.', 1)[0]}.{int(end_s)}")
    except ValueError as exc:
        raise TargetError(f"invalid address range {spec!r}") from exc
    if int(end) < int(start):
        raise TargetError(f"invalid address range {spec!r}: end is before start")
    count = int(end) - int(start) + 1
    if count > max_hosts:
        raise TargetError(
            f"{spec} expands to {count} hosts, over the limit of {max_hosts}"
        )
    return [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
