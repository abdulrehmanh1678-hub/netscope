"""A small DNS client that speaks the wire protocol directly (RFC 1035).

The standard library can only look up addresses, so this module builds
DNS queries by hand, sends them over UDP (falling back to TCP when a reply
is truncated) and decodes the answer section, including compressed names.

Supported record types: A, AAAA, CNAME, NS, PTR, MX, TXT, SOA, SRV and CAA.
Any other type is returned as hex.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import socket
import struct
import time
from dataclasses import dataclass, field

RECORD_TYPES: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "CAA": 257,
}
TYPE_NAMES: dict[int, str] = {v: k for k, v in RECORD_TYPES.items()}

RCODES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

DEFAULT_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT")
FALLBACK_NAMESERVER = "1.1.1.1"
_EDNS_UDP_SIZE = 1232
_CLASS_IN = 1
_OPT = 41


class DNSError(Exception):
    """Raised for malformed packets or failed transport."""


@dataclass
class DNSRecord:
    """One resource record from the answer or authority section."""

    name: str
    type: str
    ttl: int
    value: str


@dataclass
class DNSResponse:
    """A decoded DNS reply."""

    query: str
    type: str
    server: str
    rcode: str
    answers: list[DNSRecord] = field(default_factory=list)
    authority: list[DNSRecord] = field(default_factory=list)
    truncated: bool = False


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------


def encode_name(name: str) -> bytes:
    """Encode a domain name as a sequence of length-prefixed labels."""
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    for label in name.split("."):
        raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise DNSError(f"invalid label {label!r} in {name!r}")
        out.append(len(raw))
        out += raw
    if len(out) + 1 > 255:
        raise DNSError(f"name too long: {name!r}")
    return bytes(out) + b"\x00"


def build_query(name: str, rtype: str, query_id: int | None = None, edns: bool = True) -> bytes:
    """Build a recursive query packet for ``name`` and record type ``rtype``."""
    try:
        qtype = RECORD_TYPES[rtype.upper()]
    except KeyError as exc:
        raise DNSError(f"unsupported record type {rtype!r}") from exc
    qid = secrets.randbelow(0x10000) if query_id is None else query_id
    flags = 0x0100  # RD: recursion desired
    header = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 1 if edns else 0)
    question = encode_name(name) + struct.pack("!HH", qtype, _CLASS_IN)
    opt = b"\x00" + struct.pack("!HHIH", _OPT, _EDNS_UDP_SIZE, 0, 0) if edns else b""
    return header + question + opt


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------


def escape(raw: bytes, special: str) -> str:
    r"""Text from a reply, safe to print: other bytes become ``\DDD``, as in a zone file.

    Whoever runs the zone decides what is in it. Printed as it comes, an escape sequence in a
    TXT record could recolour the terminal, clear it, or write over the lines above.
    """
    out = []
    for char in raw.decode("utf-8", errors="surrogateescape"):
        if char in special:
            out.append("\\" + char)
        elif char.isprintable():
            out.append(char)
        else:
            out += [f"\\{byte:03d}" for byte in char.encode("utf-8", errors="surrogateescape")]
    return "".join(out)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) name starting at ``offset``.

    Returns the dotted name and the offset just past the name *in place*,
    i.e. after the first compression pointer if one was followed.
    """
    labels: list[str] = []
    end: int | None = None
    jumps = 0
    while True:
        if offset >= len(packet):
            raise DNSError("name runs past end of packet")
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise DNSError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > 64 or pointer >= len(packet):
                raise DNSError("bad or looping compression pointer")
            offset = pointer
            continue
        if length & 0xC0:
            raise DNSError(f"unsupported label type 0x{length:02x}")
        offset += 1
        if length == 0:
            break
        if offset + length > len(packet):
            raise DNSError("label runs past end of packet")
        labels.append(escape(packet[offset : offset + length], special="\\."))
        offset += length
    return (".".join(labels) + "." if labels else "."), (end if end is not None else offset)


def _decode_rdata(packet: bytes, rtype: int, offset: int, length: int) -> str:
    rdata = packet[offset : offset + length]
    if rtype == 1 and length == 4:
        return str(ipaddress.IPv4Address(rdata))
    if rtype == 28 and length == 16:
        return str(ipaddress.IPv6Address(rdata))
    if rtype in (2, 5, 12):
        return decode_name(packet, offset)[0]
    if rtype == 15:
        (pref,) = struct.unpack("!H", rdata[:2])
        return f"{pref} {decode_name(packet, offset + 2)[0]}"
    if rtype == 16:
        parts, i = [], 0
        while i < length:
            n = rdata[i]
            parts.append(escape(rdata[i + 1 : i + 1 + n], special='\\"'))
            i += 1 + n
        return " ".join(f'"{p}"' for p in parts)
    if rtype == 6:
        mname, pos = decode_name(packet, offset)
        rname, pos = decode_name(packet, pos)
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", packet[pos : pos + 20])
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    if rtype == 33:
        priority, weight, port = struct.unpack("!HHH", rdata[:6])
        return f"{priority} {weight} {port} {decode_name(packet, offset + 6)[0]}"
    if rtype == 257 and length >= 2:
        flags, tag_len = rdata[0], rdata[1]
        tag = escape(rdata[2 : 2 + tag_len], special='\\"')
        value = escape(rdata[2 + tag_len :], special='\\"')
        return f'{flags} {tag} "{value}"'
    return rdata.hex()


def _read_records(packet: bytes, offset: int, count: int) -> tuple[list[DNSRecord], int]:
    records: list[DNSRecord] = []
    for _ in range(count):
        name, offset = decode_name(packet, offset)
        if offset + 10 > len(packet):
            raise DNSError("record header runs past end of packet")
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            raise DNSError("record data runs past end of packet")
        if rtype != _OPT:
            try:
                value = _decode_rdata(packet, rtype, offset, rdlength)
            except struct.error as exc:
                raise DNSError(f"record of type {rtype} is too short") from exc
            records.append(DNSRecord(name, TYPE_NAMES.get(rtype, f"TYPE{rtype}"), ttl, value))
        offset += rdlength
    return records, offset


def parse_response(
    packet: bytes, expected_id: int | None = None
) -> tuple[int, list[DNSRecord], list[DNSRecord], bool]:
    """Decode a reply packet.

    Returns ``(rcode, answers, authority, truncated)``.
    """
    if len(packet) < 12:
        raise DNSError("reply shorter than a DNS header")
    qid, flags, qdcount, ancount, nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if expected_id is not None and qid != expected_id:
        raise DNSError("reply ID does not match the query")
    if not flags & 0x8000:
        raise DNSError("packet is not a reply")
    offset = 12
    for _ in range(qdcount):
        _, offset = decode_name(packet, offset)
        offset += 4
    answers, offset = _read_records(packet, offset, ancount)
    authority, offset = _read_records(packet, offset, nscount)
    return flags & 0x000F, answers, authority, bool(flags & 0x0200)


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------


def system_nameserver(resolv_conf: str = "/etc/resolv.conf") -> str:
    """Return the first nameserver from ``resolv.conf``, or a public fallback."""
    try:
        with open(resolv_conf, encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1].split("%", 1)[0]
    except OSError:
        pass
    return os.environ.get("NETSCOPE_NAMESERVER", FALLBACK_NAMESERVER)


def _send_udp(packet: bytes, server: str, port: int, timeout: float) -> bytes:
    """Send a query and return the reply to it.

    Anyone can send a datagram that looks like the answer. A connected socket only takes ones
    from the server's own address, and a reply has to repeat the query's ID and its question.
    Others are ignored, so a wrong guess can't end the query early either.
    """
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    deadline = time.monotonic() + timeout
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.connect((server, port))
        sock.send(packet)
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            data = sock.recv(65535)
            if _answers(packet, data):
                return data
    raise TimeoutError("timed out")


def _answers(packet: bytes, reply: bytes) -> bool:
    """Whether ``reply`` has the ID and the question of ``packet``. Case may differ in names."""
    end = decode_name(packet, 12)[1] + 4
    if reply[:2] != packet[:2]:
        return False
    # Some servers leave the question out when they refuse or don't understand it.
    no_question = reply[4:6] == b"\0\0" and len(reply) >= 12
    return no_question or reply[12:end].lower() == packet[12:end].lower()


def _send_tcp(packet: bytes, server: str, port: int, timeout: float) -> bytes:
    with socket.create_connection((server, port), timeout=timeout) as sock:
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        header = _recv_exact(sock, 2)
        (length,) = struct.unpack("!H", header)
        return _recv_exact(sock, length)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise DNSError("connection closed mid-reply")
        buf += chunk
    return bytes(buf)


def query(
    name: str,
    rtype: str = "A",
    server: str | None = None,
    port: int = 53,
    timeout: float = 3.0,
    retries: int = 2,
) -> DNSResponse:
    """Ask ``server`` (default: the system resolver) for ``name``/``rtype``."""
    server = server or system_nameserver()
    rtype = rtype.upper()
    qid = secrets.randbelow(0x10000)
    packet = build_query(name, rtype, qid)
    last_error: Exception | None = None
    for _ in range(retries + 1):
        try:
            reply = _send_udp(packet, server, port, timeout)
            rcode, answers, authority, truncated = parse_response(reply, qid)
            if truncated:
                reply = _send_tcp(packet, server, port, timeout)
                rcode, answers, authority, truncated = parse_response(reply, qid)
            return DNSResponse(
                query=name,
                type=rtype,
                server=server,
                rcode=RCODES.get(rcode, f"RCODE{rcode}"),
                answers=answers,
                authority=authority,
                truncated=truncated,
            )
        except (OSError, DNSError) as exc:
            last_error = exc
    raise DNSError(f"no reply from {server} for {name} {rtype}: {last_error}")


def reverse_name(address: str) -> str:
    """Return the ``in-addr.arpa`` / ``ip6.arpa`` name for an IP address."""
    try:
        return ipaddress.ip_address(address).reverse_pointer
    except ValueError as exc:
        raise DNSError(f"{address!r} is not an IP address") from exc


def lookup(
    name: str,
    types: tuple[str, ...] | list[str] = DEFAULT_TYPES,
    server: str | None = None,
    timeout: float = 3.0,
) -> list[DNSResponse]:
    """Query several record types for ``name``.

    If ``name`` is an IP address a single PTR (reverse) lookup is made.
    """
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return [query(name, t, server=server, timeout=timeout) for t in types]
    return [query(reverse_name(name), "PTR", server=server, timeout=timeout)]
