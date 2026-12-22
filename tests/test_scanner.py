import errno

import pytest

from netscope import scanner
from netscope.scanner import CLOSED, FILTERED, OPEN, clean_banner, probe_port, scan


class FakeSocket:
    """Stands in for socket.socket; behaviour is looked up per port."""

    behaviour: dict = {}

    def __init__(self, *args, **kwargs):
        self.port = None
        self.sent = b""

    def settimeout(self, t):
        pass

    def connect_ex(self, addr):
        self.port = addr[1]
        result = self.behaviour.get(self.port, {}).get("connect", errno.ECONNREFUSED)
        if isinstance(result, BaseException):
            raise result
        return result

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        greeting = self.behaviour.get(self.port, {}).get("banner", b"")
        if callable(greeting):
            return greeting(self)
        return greeting

    def close(self):
        pass


@pytest.fixture
def fake_net(monkeypatch):
    FakeSocket.behaviour = {}
    monkeypatch.setattr(scanner.socket, "socket", FakeSocket)
    return FakeSocket.behaviour


def test_open_closed_filtered(fake_net):
    fake_net[22] = {"connect": 0}
    fake_net[81] = {"connect": errno.ECONNREFUSED}
    fake_net[82] = {"connect": TimeoutError("timed out")}
    fake_net[83] = {"connect": errno.EHOSTUNREACH}
    assert probe_port("192.0.2.1", 22).state == OPEN
    assert probe_port("192.0.2.1", 81).state == CLOSED
    assert probe_port("192.0.2.1", 82).state == FILTERED
    assert probe_port("192.0.2.1", 83).state == FILTERED


def test_banner_is_read_from_greeting_services(fake_net):
    fake_net[22] = {"connect": 0, "banner": b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n"}
    result = probe_port("192.0.2.1", 22, grab_banner=True)
    assert result.service == "ssh"
    assert result.banner == "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"


def test_http_port_gets_head_request(fake_net):
    def respond(sock):
        assert sock.sent.startswith(b"HEAD / HTTP/1.0")
        return b"HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n"

    fake_net[80] = {"connect": 0, "banner": respond}
    assert probe_port("192.0.2.1", 80, grab_banner=True).banner == "HTTP/1.1 200 OK (nginx/1.25)"


def test_silent_port_falls_back_to_http_probe(fake_net):
    def respond(sock):
        if not sock.sent:
            raise TimeoutError("silent")
        return b"HTTP/1.0 404 Not Found\r\n\r\n"

    fake_net[7777] = {"connect": 0, "banner": respond}
    assert probe_port("192.0.2.1", 7777, grab_banner=True).banner == "HTTP/1.0 404 Not Found"


def test_no_banner_unless_asked(fake_net):
    fake_net[21] = {"connect": 0, "banner": b"220 ready\r\n"}
    assert probe_port("192.0.2.1", 21).banner is None


def test_scan_report(fake_net, monkeypatch):
    monkeypatch.setattr(scanner, "resolve_host", lambda host: "192.0.2.10")
    fake_net[443] = {"connect": 0}
    fake_net[22] = {"connect": 0}
    seen = []
    report = scan("box.test", [443, 22, 25], workers=4, on_result=seen.append)
    assert report.address == "192.0.2.10"
    assert report.ports_scanned == 3
    assert [r.port for r in report.results] == [22, 25, 443]
    assert [r.port for r in report.open_ports] == [22, 443]
    assert len(seen) == 3


@pytest.mark.parametrize(
    "raw, expected",
    [
        (b"", None),
        (b"\r\n\r\n", None),
        (b"220 mail.example.com ESMTP Postfix\r\n250 ok", "220 mail.example.com ESMTP Postfix"),
        (b"HTTP/1.1 301 Moved\r\nLocation: /\r\n", "HTTP/1.1 301 Moved"),
        (b"bin\x00\x01ary", "bin??ary"),
        (b"A" * 1000, "A" * 256),
    ],
)
def test_clean_banner(raw, expected):
    assert clean_banner(raw) == expected
