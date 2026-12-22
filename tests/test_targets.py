import socket

import pytest

from netscope import targets
from netscope.services import TOP_PORTS, service_name
from netscope.targets import TargetError, expand_network, parse_ports, resolve_host


class TestParsePorts:
    def test_single_list_and_range(self):
        assert parse_ports("22, 80,8000-8002") == [22, 80, 8000, 8001, 8002]

    def test_deduplicates_and_sorts(self):
        assert parse_ports("443,22,22,20-22") == [20, 21, 22, 443]

    def test_top_preset(self):
        assert parse_ports("top") == list(TOP_PORTS)

    def test_all_preset(self):
        ports = parse_ports("all")
        assert ports[0] == 1 and ports[-1] == 65535 and len(ports) == 65535

    @pytest.mark.parametrize("spec", ["0", "65536", "abc", "90-80", "", " , "])
    def test_rejects_bad_specs(self, spec):
        with pytest.raises(TargetError):
            parse_ports(spec)


class TestExpandNetwork:
    def test_cidr_excludes_network_and_broadcast(self):
        assert expand_network("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]

    def test_single_address(self):
        assert expand_network("10.0.0.7") == ["10.0.0.7"]

    def test_host_bits_are_tolerated(self):
        assert len(expand_network("10.0.0.5/29")) == 6

    def test_short_dash_range(self):
        assert expand_network("10.0.0.250-252") == ["10.0.0.250", "10.0.0.251", "10.0.0.252"]

    def test_full_dash_range(self):
        assert expand_network("10.0.0.255-10.0.1.1") == ["10.0.0.255", "10.0.1.0", "10.0.1.1"]

    def test_limit_on_cidr(self):
        with pytest.raises(TargetError, match="limit"):
            expand_network("10.0.0.0/8")

    def test_limit_on_dash_range(self):
        with pytest.raises(TargetError, match="limit"):
            expand_network("0.0.0.0-255.255.255.255")

    def test_custom_limit(self):
        assert len(expand_network("10.0.0.0/22", max_hosts=1022)) == 1022

    @pytest.mark.parametrize("spec", ["not-a-net", "10.0.0.9-3", "300.1.1.1/24"])
    def test_rejects_bad_networks(self, spec):
        with pytest.raises(TargetError):
            expand_network(spec)


class TestResolveHost:
    def test_ip_passthrough(self, monkeypatch):
        monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: pytest.fail("no lookup"))
        assert resolve_host("192.0.2.1") == "192.0.2.1"
        assert resolve_host("2001:db8::1") == "2001:db8::1"

    def test_prefers_ipv4(self, monkeypatch):
        infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::5", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.5", 0)),
        ]
        monkeypatch.setattr(targets.socket, "getaddrinfo", lambda *a, **k: infos)
        assert resolve_host("example.test") == "192.0.2.5"

    def test_unresolvable(self, monkeypatch):
        def boom(*a, **k):
            raise socket.gaierror(-2, "Name or service not known")

        monkeypatch.setattr(targets.socket, "getaddrinfo", boom)
        with pytest.raises(TargetError, match="cannot resolve"):
            resolve_host("nope.invalid")


def test_service_names(monkeypatch):
    assert service_name(22) == "ssh"
    assert service_name(443) == "https"

    def unknown(*a):
        raise OSError("port/proto not found")

    monkeypatch.setattr("netscope.services.socket.getservbyport", unknown)
    assert service_name(49999) == "unknown"
