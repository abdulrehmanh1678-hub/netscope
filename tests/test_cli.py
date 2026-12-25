import json
import subprocess
import sys

import pytest

from netscope import __version__, cli, dns, scanner, sweep, traceroute


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.fixture
def fake_scan(monkeypatch):
    captured = {}

    def fake(host, ports, **kwargs):
        captured.update(host=host, ports=ports, **kwargs)
        results = [
            scanner.PortResult(22, scanner.OPEN, "ssh", "SSH-2.0-OpenSSH_9.6", 0.4),
            scanner.PortResult(23, scanner.CLOSED, "telnet", None, 0.2),
            scanner.PortResult(80, scanner.FILTERED, "http"),
        ]
        return scanner.ScanReport(host, "192.0.2.1", "2026-01-01T00:00:00+00:00", 0.5, 3, results)

    monkeypatch.setattr(scanner, "scan", fake)
    return captured


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_command_is_required(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == 2


def test_scan_table(capsys, fake_scan):
    code, out, _ = run(capsys, "scan", "box.test", "-p", "22-23,80", "-b", "--no-color")
    assert code == 0
    assert fake_scan["ports"] == [22, 23, 80] and fake_scan["grab_banner"] is True
    assert "1 open, 1 closed, 1 filtered" in out
    assert "SSH-2.0-OpenSSH_9.6" in out
    assert "telnet" not in out  # closed ports hidden by default


def test_scan_show_closed(capsys, fake_scan):
    _, out, _ = run(capsys, "scan", "box.test", "--show-closed")
    assert "telnet" in out and "filtered" in out


def test_scan_json_and_output_file(capsys, fake_scan, tmp_path):
    target = tmp_path / "scan.json"
    code, out, _ = run(capsys, "scan", "box.test", "-f", "json", "-o", str(target))
    assert code == 0
    data = json.loads(out)
    assert data["address"] == "192.0.2.1"
    assert data["results"][0] == {
        "port": 22,
        "state": "open",
        "service": "ssh",
        "banner": "SSH-2.0-OpenSSH_9.6",
        "latency_ms": 0.4,
    }
    assert json.loads(target.read_text()) == data


def test_bad_ports_exit_1(capsys):
    code, _, err = run(capsys, "scan", "box.test", "-p", "70000")
    assert code == 1 and "outside 1-65535" in err


def test_negative_timeout_is_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "box.test", "-t", "-1"])
    assert exc.value.code == 2


def test_sweep(capsys, monkeypatch):
    def fake(network, **kwargs):
        assert kwargs["method"] == "tcp"
        return sweep.SweepReport(
            network,
            "tcp",
            0.1,
            2,
            [
                sweep.HostResult("10.0.0.1", True, 0.5, "router.lan"),
                sweep.HostResult("10.0.0.2", False),
            ],
        )

    monkeypatch.setattr(sweep, "sweep", fake)
    code, out, _ = run(capsys, "sweep", "10.0.0.0/30", "-m", "tcp")
    assert code == 0 and "1 of 2 hosts up" in out and "router.lan" in out
    assert "10.0.0.2" not in out


def test_dns(capsys, monkeypatch):
    def fake(name, types, server=None, timeout=3.0):
        assert types == ["MX", "TXT"] and server == "192.0.2.53"
        return [
            dns.DNSResponse(
                name,
                "MX",
                server,
                "NOERROR",
                [dns.DNSRecord("example.com.", "MX", 300, "10 mail.example.com.")],
            ),
            dns.DNSResponse(name, "TXT", server, "NXDOMAIN"),
        ]

    monkeypatch.setattr(dns, "lookup", fake)
    code, out, _ = run(capsys, "dns", "example.com", "-t", "mx", "-t", "TXT", "-s", "192.0.2.53")
    assert code == 0
    assert "10 mail.example.com." in out and "NXDOMAIN" in out and "(no records)" in out


def test_dns_error(capsys, monkeypatch):
    def fail(*a, **k):
        raise dns.DNSError("no reply from 192.0.2.53")

    monkeypatch.setattr(dns, "lookup", fail)
    code, _, err = run(capsys, "dns", "example.com")
    assert code == 1 and "no reply" in err


def test_trace(capsys, monkeypatch):
    report = traceroute.TraceReport(
        "dest.test",
        "198.51.100.7",
        True,
        [
            traceroute.Hop(1, "10.0.0.1", "gw.lan", [1.0, 1.2]),
            traceroute.Hop(2, None, None, [None, None]),
            traceroute.Hop(3, "198.51.100.7", None, [9.5, None]),
        ],
    )
    monkeypatch.setattr(traceroute, "trace", lambda host, **k: report)
    code, out, _ = run(capsys, "trace", "dest.test")
    assert code == 0
    assert "reached in 3 hops" in out
    assert "1.00  1.20" in out and "9.50  *" in out


def test_trace_permission_error(capsys, monkeypatch):
    def fail(*a, **k):
        raise traceroute.TracerouteError("traceroute needs raw sockets: run it with sudo")

    monkeypatch.setattr(traceroute, "trace", fail)
    code, _, err = run(capsys, "trace", "dest.test")
    assert code == 1 and "sudo" in err


def test_trace_says_who_refused(capsys, monkeypatch):
    hops = [traceroute.Hop(1, "10.0.0.1", None, [1.0])]
    report = traceroute.TraceReport(
        "dest.test", "198.51.100.7", False, hops, stopped="10.0.0.1 says the host is unreachable"
    )
    monkeypatch.setattr(traceroute, "trace", lambda host, **k: report)
    _, out, _ = run(capsys, "trace", "dest.test")
    assert "not reached in 1 hops: 10.0.0.1 says the host is unreachable" in out


def test_output_that_cannot_be_written(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(dns, "lookup", lambda *a, **k: [])
    code, _, err = run(capsys, "dns", "example.com", "-o", str(tmp_path / "missing" / "out.txt"))
    assert code == 1
    assert "cannot write" in err


def test_a_reader_that_leaves_early(tmp_path):
    """Like `netscope ... | head -0`."""
    code = (
        "import sys; from netscope import cli, dns; dns.lookup = lambda *a, **k: [];"
        "sys.exit(cli.main(['dns', 'example.com', '-f', 'json']))"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    child.stdout.close()
    assert child.stderr.read() == b""
    child.stderr.close()
    assert child.wait() == 0
