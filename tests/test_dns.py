import socket
import struct
import threading

import pytest

from netscope import dns
from netscope.dns import DNSError, build_query, decode_name, encode_name, parse_response

QID = 0xBEEF


def record(name_ptr: bytes, rtype: int, ttl: int, rdata: bytes) -> bytes:
    return name_ptr + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata


def response(
    qname: str,
    qtype: int,
    answers: list[bytes],
    flags: int = 0x8180,
    authority: list[bytes] | None = None,
) -> bytes:
    authority = authority or []
    header = struct.pack("!HHHHHH", QID, flags, 1, len(answers), len(authority), 0)
    question = encode_name(qname) + struct.pack("!HH", qtype, 1)
    return header + question + b"".join(answers) + b"".join(authority)


PTR_QNAME = b"\xc0\x0c"  # compression pointer to the question name at offset 12


class TestEncoding:
    def test_encode_name(self):
        assert encode_name("www.example.com") == b"\x03www\x07example\x03com\x00"
        assert encode_name("example.com.") == b"\x07example\x03com\x00"
        assert encode_name(".") == b"\x00"

    def test_encode_idn(self):
        assert encode_name("bücher.de").startswith(b"\x0dxn--bcher-kva")

    @pytest.mark.parametrize("bad", ["a..b", "x" * 64 + ".com", ".".join(["abcdefgh"] * 40)])
    def test_encode_rejects_bad_names(self, bad):
        with pytest.raises(DNSError):
            encode_name(bad)

    def test_build_query_layout(self):
        packet = build_query("example.com", "MX", query_id=0x1234)
        qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", packet[:12])
        assert (qid, flags, qd, an, ns, ar) == (0x1234, 0x0100, 1, 0, 0, 1)
        qname_end = 12 + len(encode_name("example.com"))
        assert struct.unpack("!HH", packet[qname_end : qname_end + 4]) == (15, 1)
        # EDNS0 OPT pseudo-record advertising a 1232 byte UDP payload
        assert packet[qname_end + 4 :] == b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)

    def test_build_query_rejects_unknown_type(self):
        with pytest.raises(DNSError):
            build_query("example.com", "BOGUS")


class TestDecoding:
    def test_decode_compressed_name(self):
        packet = b"\x00" * 12 + b"\x07example\x03com\x00" + b"\x03www\xc0\x0c"
        name, end = decode_name(packet, 25)
        assert name == "www.example.com."
        assert end == len(packet)

    def test_pointer_loop_is_detected(self):
        packet = b"\x00" * 12 + b"\xc0\x0c"
        with pytest.raises(DNSError, match="pointer"):
            decode_name(packet, 12)

    def test_truncated_label(self):
        with pytest.raises(DNSError):
            decode_name(b"\x00" * 12 + b"\x09abc", 12)

    def test_a_and_aaaa(self):
        pkt = response(
            "example.com",
            1,
            [
                record(PTR_QNAME, 1, 300, bytes([93, 184, 216, 34])),
                record(PTR_QNAME, 28, 60, bytes.fromhex("20010db8000000000000000000000001")),
            ],
        )
        rcode, answers, authority, tc = parse_response(pkt, QID)
        assert rcode == 0 and not tc and authority == []
        assert [(a.type, a.value, a.ttl) for a in answers] == [
            ("A", "93.184.216.34", 300),
            ("AAAA", "2001:db8::1", 60),
        ]
        assert answers[0].name == "example.com."

    def test_mx_ns_cname_with_compression(self):
        pkt = response(
            "example.com",
            15,
            [
                record(PTR_QNAME, 15, 3600, struct.pack("!H", 10) + b"\x04mail\xc0\x0c"),
                record(PTR_QNAME, 2, 3600, b"\x03ns1\xc0\x0c"),
                record(PTR_QNAME, 5, 3600, b"\x03www\xc0\x0c"),
            ],
        )
        _, answers, _, _ = parse_response(pkt)
        assert [a.value for a in answers] == [
            "10 mail.example.com.",
            "ns1.example.com.",
            "www.example.com.",
        ]

    def test_txt_multiple_strings(self):
        rdata = b"\x0fv=spf1 -all xyz" + b"\x05hello"
        pkt = response("example.com", 16, [record(PTR_QNAME, 16, 120, rdata)])
        _, answers, _, _ = parse_response(pkt)
        assert answers[0].value == '"v=spf1 -all xyz" "hello"'

    @pytest.mark.parametrize(
        ("raw", "shown"),
        [
            (b"red \x1b[31malert", r'"red \027[31malert"'),
            (b'say "hi" \\ bye', r'"say \"hi\" \\ bye"'),
            ("café 🎄".encode(), '"café 🎄"'),
            (b"half \xc3 a letter", r'"half \195 a letter"'),
            ("turned \u202eround".encode(), r'"turned \226\128\174round"'),
            (b"two\r\nlines", r'"two\013\010lines"'),
        ],
    )
    def test_text_cannot_command_the_terminal(self, raw, shown):
        for kind, start in ((16, bytes([len(raw)])), (257, b"\x00\x05issue")):
            pkt = response("example.com", kind, [record(PTR_QNAME, kind, 60, start + raw)])
            _, answers, _, _ = parse_response(pkt)
            assert answers[0].value == (shown if kind == 16 else f"0 issue {shown}")

    def test_names_cannot_either(self):
        label = b"a.b\x1b[2J"
        assert (
            decode_name(bytes([len(label)]) + label + b"\x03com\x00", 0)[0] == r"a\.b\027[2J.com."
        )

    def test_soa_in_authority_on_nxdomain(self):
        soa = (
            b"\x03ns1\xc0\x0c"
            + b"\x05admin\xc0\x0c"
            + struct.pack("!IIIII", 2024, 7200, 900, 86400, 300)
        )
        pkt = response(
            "missing.example.com", 1, [], flags=0x8183, authority=[record(b"\xc0\x0c", 6, 300, soa)]
        )
        rcode, answers, authority, _ = parse_response(pkt)
        assert dns.RCODES[rcode] == "NXDOMAIN"
        assert answers == []
        assert authority[0].type == "SOA"
        assert authority[0].value.split() == [
            "ns1.missing.example.com.",
            "admin.missing.example.com.",
            "2024",
            "7200",
            "900",
            "86400",
            "300",
        ]

    def test_srv_caa_and_unknown(self):
        srv = struct.pack("!HHH", 5, 10, 5060) + b"\x03sip\xc0\x0c"
        caa = b"\x00\x05issue" + b"letsencrypt.org"
        pkt = response(
            "example.com",
            33,
            [
                record(PTR_QNAME, 33, 60, srv),
                record(PTR_QNAME, 257, 60, caa),
                record(PTR_QNAME, 99, 60, b"\xde\xad"),
            ],
        )
        _, answers, _, _ = parse_response(pkt)
        assert answers[0].value == "5 10 5060 sip.example.com."
        assert answers[1].value == '0 issue "letsencrypt.org"'
        assert (answers[2].type, answers[2].value) == ("TYPE99", "dead")

    def test_truncated_flag(self):
        pkt = response("example.com", 16, [], flags=0x8380)
        assert parse_response(pkt)[3] is True

    def test_mismatched_id(self):
        with pytest.raises(DNSError, match="ID"):
            parse_response(response("example.com", 1, []), expected_id=1)

    def test_query_packet_is_not_a_reply(self):
        with pytest.raises(DNSError, match="not a reply"):
            parse_response(build_query("example.com", "A"))

    def test_short_packet(self):
        with pytest.raises(DNSError):
            parse_response(b"\x00\x01")

    def test_rdata_overrun(self):
        pkt = response("example.com", 1, [record(PTR_QNAME, 1, 1, b"\x01\x02\x03\x04")])
        with pytest.raises(DNSError):
            parse_response(pkt[:-2])


class TestTransport:
    def test_query_uses_udp(self, monkeypatch):
        monkeypatch.setattr(dns.secrets, "randbelow", lambda n: QID)
        sent = {}

        def fake_udp(packet, server, port, timeout):
            sent["server"] = (server, port)
            return response("example.com", 1, [record(PTR_QNAME, 1, 5, b"\x7f\x00\x00\x01")])

        monkeypatch.setattr(dns, "_send_udp", fake_udp)
        result = dns.query("example.com", "a", server="192.0.2.53")
        assert sent["server"] == ("192.0.2.53", 53)
        assert result.type == "A" and result.rcode == "NOERROR"
        assert result.answers[0].value == "127.0.0.1"

    def test_truncated_reply_retries_over_tcp(self, monkeypatch):
        monkeypatch.setattr(dns.secrets, "randbelow", lambda n: QID)
        monkeypatch.setattr(
            dns, "_send_udp", lambda *a: response("example.com", 16, [], flags=0x8380)
        )
        monkeypatch.setattr(
            dns,
            "_send_tcp",
            lambda *a: response("example.com", 16, [record(PTR_QNAME, 16, 5, b"\x04long")]),
        )
        result = dns.query("example.com", "TXT", server="192.0.2.53")
        assert result.answers[0].value == '"long"'
        assert result.truncated is False

    def test_timeouts_raise_after_retries(self, monkeypatch):
        calls = []

        def timeout(*a):
            calls.append(1)
            raise TimeoutError("timed out")

        monkeypatch.setattr(dns, "_send_udp", timeout)
        with pytest.raises(DNSError, match="no reply"):
            dns.query("example.com", server="192.0.2.53", retries=2)
        assert len(calls) == 3

    def test_lookup_ip_does_reverse(self, monkeypatch):
        asked = []
        monkeypatch.setattr(dns, "query", lambda name, t, **k: asked.append((name, t)))
        dns.lookup("192.0.2.4")
        assert asked == [("4.2.0.192.in-addr.arpa", "PTR")]

    def test_lookup_name_queries_each_type(self, monkeypatch):
        asked = []
        monkeypatch.setattr(dns, "query", lambda name, t, **k: asked.append(t))
        dns.lookup("example.com", ["A", "MX"])
        assert asked == ["A", "MX"]

    def test_reverse_name_rejects_names(self):
        with pytest.raises(DNSError):
            dns.reverse_name("example.com")

    def test_system_nameserver(self, tmp_path):
        conf = tmp_path / "resolv.conf"
        conf.write_text("# comment\nsearch lan\nnameserver fe80::1%eth0\nnameserver 9.9.9.9\n")
        assert dns.system_nameserver(str(conf)) == "fe80::1"

    def test_system_nameserver_fallback(self, tmp_path, monkeypatch):
        monkeypatch.delenv("NETSCOPE_NAMESERVER", raising=False)
        assert dns.system_nameserver(str(tmp_path / "missing")) == dns.FALLBACK_NAMESERVER


class TestOnLoopback:
    """Real datagrams, on this machine only."""

    @pytest.fixture
    def server(self):
        """Starts a server for one query. ``answer`` gets the query and two sockets to reply on."""
        sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
            sock.settimeout(5)
        threads = []

        def start(answer):
            def work():
                query, client = sockets[0].recvfrom(2000)
                for sock, reply in answer(query, *sockets):
                    sock.sendto(reply, client)

            threads.append(threading.Thread(target=work))
            threads[-1].start()
            return sockets[0].getsockname()[1]

        yield start
        for thread in threads:
            thread.join()
        for sock in sockets:
            sock.close()

    @staticmethod
    def reply_to(query, address, name="example.com"):
        full = response(name, 1, [record(PTR_QNAME, 1, 5, bytes(address))])
        return query[:2] + full[2:]

    def test_only_the_servers_own_answer_counts(self, server):
        def answer(query, own, other):
            forged = self.reply_to(query, (6, 6, 6, 6))
            true = self.reply_to(query, (192, 0, 2, 1))
            wrong_id = bytes([query[0] ^ 1]) + forged[1:]
            wrong_name = self.reply_to(query, (6, 6, 6, 6), "example.net")
            return [(other, forged), (own, wrong_id), (own, wrong_name), (own, b""), (own, true)]

        result = dns.query("example.com", "A", "127.0.0.1", server(answer), timeout=5, retries=0)
        assert [a.value for a in result.answers] == ["192.0.2.1"]

    def test_a_refusal_without_the_question_counts(self, server):
        def answer(query, own, other):
            return [(own, query[:2] + struct.pack("!HHHHH", 0x8185, 0, 0, 0, 0))]

        result = dns.query("example.com", "A", "127.0.0.1", server(answer), timeout=5, retries=0)
        assert (result.rcode, result.answers) == ("REFUSED", [])

    def test_nothing_but_noise_is_a_timeout(self, server):
        port = server(lambda query, own, other: [(own, b"noise"), (other, b"noise")])
        with pytest.raises(DNSError, match="timed out"):
            dns.query("example.com", "A", "127.0.0.1", port, timeout=0.3, retries=0)


@pytest.mark.parametrize("kind", [6, 15, 33])
def test_a_record_that_is_too_short_is_an_error_and_not_a_crash(kind):
    packet = response("example.com", kind, [record(PTR_QNAME, kind, 60, b"\0")])
    with pytest.raises(DNSError):
        parse_response(packet)
