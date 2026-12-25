import socket
import struct

import pytest

from netscope import traceroute
from netscope.traceroute import (
    ICMP_DEST_UNREACHABLE,
    ICMP_TIME_EXCEEDED,
    TracerouteError,
    parse_icmp_reply,
    trace,
)

DEST = "198.51.100.7"


def ipv4_header(src: str, dst: str, proto: int) -> bytes:
    return struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        0,
        0,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )


def icmp_error(
    router: str, icmp_type: int, dest_port: int, dest: str = DEST, code: int = 0
) -> bytes:
    """An IPv4 packet carrying an ICMP error that quotes one of our UDP probes."""
    quoted = ipv4_header("10.0.0.2", dest, socket.IPPROTO_UDP) + struct.pack(
        "!HHHH", 50000, dest_port, 16, 0
    )
    icmp = struct.pack("!BBHI", icmp_type, code, 0, 0) + quoted
    return ipv4_header(router, "10.0.0.2", socket.IPPROTO_ICMP) + icmp


class TestParse:
    def test_time_exceeded(self):
        reply = parse_icmp_reply(icmp_error("10.0.0.1", ICMP_TIME_EXCEEDED, 33434))
        assert (reply.source, reply.icmp_type, reply.orig_dest, reply.orig_dest_port) == (
            "10.0.0.1",
            11,
            DEST,
            33434,
        )

    def test_port_unreachable(self):
        reply = parse_icmp_reply(icmp_error(DEST, ICMP_DEST_UNREACHABLE, 33440, code=3))
        assert reply.icmp_type == 3 and reply.code == 3 and reply.orig_dest_port == 33440

    def test_echo_reply_has_no_probe(self):
        pkt = ipv4_header("10.0.0.1", "10.0.0.2", 1) + struct.pack("!BBHHH", 0, 0, 0, 1, 1)
        reply = parse_icmp_reply(pkt)
        assert reply.icmp_type == 0 and reply.orig_dest_port is None

    @pytest.mark.parametrize("pkt", [b"", b"\x45" + b"\x00" * 10, b"\x60" + b"\x00" * 40])
    def test_garbage(self, pkt):
        assert parse_icmp_reply(pkt) is None


class FakeRecv:
    def __init__(self, queue):
        self.queue = queue
        self.closed = False

    def recvfrom(self, n):
        return self.queue.pop(0), ("0.0.0.0", 0)

    def close(self):
        self.closed = True


class FakeSend:
    def __init__(self):
        self.ttl = None
        self.sent = []
        self.closed = False

    def setsockopt(self, level, opt, value):
        self.ttl = value

    def sendto(self, data, addr):
        self.sent.append((self.ttl, addr[1]))

    def close(self):
        self.closed = True


class Network:
    """Simulates a 3-hop path where hop 2 never answers."""

    def __init__(self):
        self.recv = FakeRecv([])
        self.send = FakeSend()

    def respond(self):
        ttl, port = self.send.sent[-1]
        if ttl == 1:
            # unrelated ICMP first, which must be ignored
            self.recv.queue.append(icmp_error("10.9.9.9", ICMP_TIME_EXCEEDED, 1))
            self.recv.queue.append(icmp_error("10.0.0.1", ICMP_TIME_EXCEEDED, port))
        elif ttl == 3:
            self.recv.queue.append(icmp_error(DEST, ICMP_DEST_UNREACHABLE, port, code=3))
        return bool(self.recv.queue)


@pytest.fixture
def network(monkeypatch):
    net = Network()

    def wait_readable(sock, timeout):
        return bool(sock.queue) or net.respond()

    monkeypatch.setattr(traceroute, "_wait_readable", wait_readable)
    monkeypatch.setattr(traceroute, "resolve_host", lambda host: DEST)
    monkeypatch.setattr(traceroute, "_hostname", lambda ip: "gw.lan" if ip == "10.0.0.1" else None)
    return net


def test_trace_path(network):
    hops = []
    report = trace(
        "dest.test",
        probes=2,
        timeout=0.01,
        on_hop=hops.append,
        open_sockets=lambda: (network.recv, network.send),
    )
    assert report.reached is True
    assert [h.ttl for h in report.hops] == [1, 2, 3]
    assert report.hops[0].address == "10.0.0.1" and report.hops[0].hostname == "gw.lan"
    assert report.hops[1].address is None and report.hops[1].rtts_ms == [None, None]
    assert report.hops[1].best_ms is None
    assert report.hops[2].address == DEST
    assert all(r is not None for r in report.hops[2].rtts_ms)
    assert len(hops) == 3
    assert network.recv.closed and network.send.closed
    # every probe goes to its own port so replies can be matched
    ports = [p for _, p in network.send.sent]
    assert len(ports) == len(set(ports)) == 6


def test_trace_gives_up_at_max_hops(network, monkeypatch):
    report = trace(
        "dest.test",
        max_hops=2,
        probes=1,
        timeout=0.01,
        resolve_names=False,
        open_sockets=lambda: (network.recv, network.send),
    )
    assert report.reached is False and len(report.hops) == 2
    assert report.hops[0].hostname is None


@pytest.mark.parametrize(
    ("source", "code", "reached", "stopped"),
    [
        ("10.0.0.9", 1, False, "10.0.0.9 says the host is unreachable"),
        ("10.0.0.9", 13, False, "10.0.0.9 says a filter prohibits it"),
        ("10.0.0.9", 11, False, "10.0.0.9 says unreachable, code 11"),
        ("10.0.0.9", 3, True, None),  # the destination itself, behind an address translator
        (DEST, 10, True, None),  # the destination's own firewall
    ],
)
def test_a_refusal_on_the_way_is_not_an_arrival(network, source, code, reached, stopped):
    def refuse():
        port = network.send.sent[-1][1]
        network.recv.queue.append(icmp_error(source, ICMP_DEST_UNREACHABLE, port, code=code))
        return True

    network.respond = refuse
    report = trace(
        "dest.test",
        probes=1,
        timeout=0.01,
        open_sockets=lambda: (network.recv, network.send),
    )
    assert (report.reached, report.stopped, len(report.hops)) == (reached, stopped, 1)


def test_no_way_out_is_an_error_and_not_a_crash(network, monkeypatch):
    def sendto(data, addr):
        raise OSError(101, "Network is unreachable")

    monkeypatch.setattr(network.send, "sendto", sendto)
    with pytest.raises(TracerouteError, match="Network is unreachable"):
        trace("dest.test", open_sockets=lambda: (network.recv, network.send))
    assert network.recv.closed and network.send.closed


def test_trace_rejects_ipv6(monkeypatch):
    monkeypatch.setattr(traceroute, "resolve_host", lambda host: "2001:db8::1")
    with pytest.raises(TracerouteError, match="IPv4"):
        trace("v6.test", open_sockets=lambda: pytest.fail("should not open sockets"))


def test_permission_error_is_explained(monkeypatch):
    def denied(*a, **k):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(traceroute.socket, "socket", denied)
    with pytest.raises(TracerouteError, match="sudo"):
        traceroute._open_sockets()
