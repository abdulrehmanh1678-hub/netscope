"""Compare NetScope with nmap, dig and traceroute on the lab network.

docker compose up -d
docker compose exec probe python3 tests/lab/compare.py
"""

from __future__ import annotations

import re
import subprocess
import sys
from xml.etree import ElementTree

from netscope import cli, dns, scanner, sweep, traceroute

PORTS = "172.30.1.10"
NEAR = "172.30.1.0/26"
NAMESERVER = "172.30.1.53"
SPEC = "1-1024,6379,8081-8083,40000"
RECORDS = [
    ("lab.test", kind) for kind in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "CNAME", "SRV")
] + [
    ("www.lab.test", "A"),
    ("_sip._tcp.lab.test", "SRV"),
    ("quotes.lab.test", "TXT"),
    ("accents.lab.test", "TXT"),
    ("escape.lab.test", "TXT"),
    ("long.lab.test", "TXT"),
    ("big.lab.test", "TXT"),
    ("any.wild.lab.test", "A"),
    ("missing.lab.test", "A"),
    ("10.1.30.172.in-addr.arpa", "PTR"),
]
ROUTES = {
    "10.99.2.10": "a host behind the router",
    "10.99.2.66": "a host that the router keeps people away from",
    "10.99.2.77": "an address that nobody has",
    "10.99.1.2": "the router itself",
}


def run(*command: str) -> str:
    return subprocess.run(command, capture_output=True, text=True, check=True, timeout=120).stdout


def nmap(*options: str) -> ElementTree.Element:
    return ElementTree.fromstring(run("nmap", "-n", "-oX", "-", *options))


def scan_states() -> tuple[object, object]:
    ours = scanner.scan(PORTS, cli.parse_ports(SPEC), timeout=1)
    report = nmap("-Pn", "-sT", "-p", SPEC, "--max-retries", "1", PORTS)
    theirs = {int(p.get("portid", "0")): p[0].get("state") for p in report.iter("port")}
    default = {extra.get("state") for extra in report.iter("extraports")}
    return (
        {r.port: r.state for r in ours.results if r.state != "closed"},
        {port: state for port, state in theirs.items() if state != "closed"}
        if default == {"closed"}
        else default,
    )


def hosts_up(method: str) -> tuple[object, object]:
    probe = "-PE" if method == "icmp" else "-PS80,443,22,445,3389"
    report = nmap("-sn", "--disable-arp-ping", probe, NEAR)
    up = [host for host in report.iter("host") if host.find("status").get("state") == "up"]
    theirs = [host.find("address").get("addr") for host in up]
    return sorted(r.address for r in sweep.sweep(NEAR, method).alive), sorted(theirs)


def readable(value: str) -> str:
    """dig writes every byte above 127 as a number. NetScope shows the letter where it is one."""
    raw = re.sub(rb"(?:\\(?:12[89]|1[3-9]\d|2\d\d))+", _bytes, value.encode())
    return raw.decode()


def _bytes(found: re.Match[bytes]) -> bytes:
    raw = bytes(int(number) for number in found[0].split(b"\\")[1:])
    try:
        raw.decode()
    except UnicodeDecodeError:
        return found[0]
    return raw


def records(name: str, kind: str) -> tuple[object, object]:
    answer = dns.query(name, kind, NAMESERVER)
    text = run("dig", f"@{NAMESERVER}", "+noall", "+answer", "+comments", "+ttlid", name, kind)
    theirs = [
        line.split(None, 4) for line in text.splitlines() if line and not line.startswith(";")
    ]
    status = re.search(r"status: (\w+)", text)
    return (
        (answer.rcode, sorted((a.name, str(a.ttl), a.type, a.value) for a in answer.answers)),
        (
            status and status[1],
            sorted((n, ttl, kind, readable(value)) for n, ttl, _, kind, value in theirs),
        ),
    )


def route(address: str) -> tuple[object, object]:
    ours = traceroute.trace(address, max_hops=4, timeout=4, probes=1, resolve_names=False)
    text = run("traceroute", "-n", "-q", "1", "-w", "4", "-m", "4", address)
    theirs = [line.split() for line in text.splitlines()[1:]]
    arrived = theirs[-1][1] == address
    return ([h.address for h in ours.hops], ours.reached), ([hop[1] for hop in theirs], arrived)


def main() -> int:
    checks = [
        ("ports: the state of 1,029, next to nmap", scan_states),
        ("sweep: who answers a ping, next to nmap", lambda: hosts_up("icmp")),
        ("sweep: who answers on TCP, next to nmap", lambda: hosts_up("tcp")),
        *(
            (f"dns: {name} {kind}, next to dig", lambda name=name, kind=kind: records(name, kind))
            for name, kind in RECORDS
        ),
        *(
            (f"trace: {what}, next to traceroute", lambda a=a: route(a))
            for a, what in ROUTES.items()
        ),
    ]
    wrong = 0
    for label, check in checks:
        try:
            ours, theirs = check()
        except Exception as exc:  # noqa: BLE001 - a crash is a finding like any other
            ours, theirs = f"{type(exc).__name__}: {exc}", None
        same = ours == theirs
        wrong += not same
        print("same " if same else "WRONG", label)
        if not same:
            print(f"        ours:   {ascii(ours)[:600]}\n        theirs: {ascii(theirs)[:600]}")
    print(f"\n{len(checks) - wrong} of {len(checks)} the same")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
