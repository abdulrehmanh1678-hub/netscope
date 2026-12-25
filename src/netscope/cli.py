"""Command-line interface: ``netscope scan | sweep | dns | trace``."""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Callable, Sequence
from typing import TextIO

from netscope import __version__, dns, scanner, sweep, traceroute
from netscope.output import paint, render_table, to_json, use_color
from netscope.targets import DEFAULT_MAX_HOSTS, TargetError, parse_ports

ETHICS_NOTE = "Only scan hosts and networks you own or have written permission to test."

STATE_COLORS = {scanner.OPEN: "green", scanner.CLOSED: "red", scanner.FILTERED: "yellow"}


class Progress:
    """A one-line ``done/total`` counter on stderr, shown only on a terminal."""

    def __init__(self, total: int, label: str, stream: TextIO = sys.stderr) -> None:
        self.total = total
        self.label = label
        self.done = 0
        self.stream = stream
        self.enabled = stream.isatty() and total > 1

    def tick(self, *_: object) -> None:
        self.done += 1
        if self.enabled:
            self.stream.write(f"\r{self.label} {self.done}/{self.total}")
            self.stream.flush()

    def close(self) -> None:
        if self.enabled:
            self.stream.write("\r" + " " * (len(self.label) + 24) + "\r")
            self.stream.flush()


# ---------------------------------------------------------------------------
# Formatters
# ---------------------------------------------------------------------------


def format_scan(report: scanner.ScanReport, show_closed: bool, color: bool) -> str:
    shown = report.results if show_closed else report.open_ports
    rows = [
        [
            r.port,
            paint(r.state, STATE_COLORS.get(r.state, ""), color),
            r.service,
            r.latency_ms,
            r.banner,
        ]
        for r in shown
    ]
    counts = {state: sum(1 for r in report.results if r.state == state) for state in STATE_COLORS}
    header = (
        f"Scan of {report.target} ({report.address}): {report.ports_scanned} ports in "
        f"{report.duration_s}s, {counts['open']} open, {counts['closed']} closed, "
        f"{counts['filtered']} filtered"
    )
    if not rows:
        return header + "\nNo open ports found."
    return header + "\n\n" + render_table(["PORT", "STATE", "SERVICE", "RTT(ms)", "BANNER"], rows)


def format_sweep(report: sweep.SweepReport, color: bool) -> str:
    alive = report.alive
    header = (
        f"Sweep of {report.network} ({report.method}): {len(alive)} of "
        f"{report.hosts_scanned} hosts up in {report.duration_s}s"
    )
    if not alive:
        return header + "\nNo hosts responded."
    rows = [[paint(h.address, "green", color), h.rtt_ms, h.hostname] for h in alive]
    return header + "\n\n" + render_table(["HOST", "RTT(ms)", "HOSTNAME"], rows)


def format_dns(responses: Sequence[dns.DNSResponse], color: bool) -> str:
    blocks = []
    for resp in responses:
        title = paint(f"{resp.type} {resp.query}", "bold", color)
        status = "" if resp.rcode == "NOERROR" else f"  [{paint(resp.rcode, 'red', color)}]"
        if resp.answers:
            body = render_table(
                ["NAME", "TYPE", "TTL", "VALUE"],
                [[a.name, a.type, a.ttl, a.value] for a in resp.answers],
            )
        else:
            body = "(no records)"
        blocks.append(f"{title}{status}\n{body}")
    return "\n\n".join(blocks)


def format_trace(report: traceroute.TraceReport, color: bool) -> str:
    rows = []
    for hop in report.hops:
        rtts = "  ".join("*" if r is None else f"{r:.2f}" for r in hop.rtts_ms)
        rows.append([hop.ttl, hop.address or "*", hop.hostname, rtts])
    verdict = (
        paint("reached", "green", color)
        if report.reached
        else paint("not reached", "yellow", color)
    )
    header = f"Route to {report.target} ({report.address}): {verdict} in {len(report.hops)} hops"
    if report.stopped:
        header += f": {report.stopped}"
    return header + "\n\n" + render_table(["HOP", "ADDRESS", "HOSTNAME", "RTT(ms)"], rows)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_scan(args: argparse.Namespace) -> object:
    ports = parse_ports(args.ports)
    progress = Progress(len(ports), "scanning") if args.format == "table" else None
    try:
        report = scanner.scan(
            args.host,
            ports,
            timeout=args.timeout,
            workers=args.workers,
            grab_banner=args.banner,
            on_result=progress.tick if progress else None,
        )
    finally:
        if progress:
            progress.close()
    if args.format == "json":
        return report
    return format_scan(report, args.show_closed, args.color)


def cmd_sweep(args: argparse.Namespace) -> object:
    report = sweep.sweep(
        args.network,
        method=args.method,
        timeout=args.timeout,
        workers=args.workers,
        resolve_names=args.resolve,
        max_hosts=args.max_hosts,
    )
    return report if args.format == "json" else format_sweep(report, args.color)


def cmd_dns(args: argparse.Namespace) -> object:
    types = [t.upper() for t in args.type] if args.type else list(dns.DEFAULT_TYPES)
    responses = dns.lookup(args.name, types, server=args.server, timeout=args.timeout)
    return responses if args.format == "json" else format_dns(responses, args.color)


def cmd_trace(args: argparse.Namespace) -> object:
    on_hop: Callable[[traceroute.Hop], None] | None = None
    if args.format == "table" and sys.stderr.isatty():

        def on_hop(hop: traceroute.Hop) -> None:
            sys.stderr.write(f"\rhop {hop.ttl}: {hop.address or '*'}" + " " * 20)
            sys.stderr.flush()

    report = traceroute.trace(
        args.host,
        max_hops=args.max_hops,
        timeout=args.timeout,
        probes=args.probes,
        resolve_names=not args.no_resolve,
        on_hop=on_hop,
    )
    if on_hop is not None:
        sys.stderr.write("\r" + " " * 60 + "\r")
    return report if args.format == "json" else format_trace(report, args.color)


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "-f",
        "--format",
        choices=("table", "json"),
        default="table",
        help="output format (default: table)",
    )
    common.add_argument("-o", "--output", metavar="FILE", help="also write the output to FILE")
    common.add_argument("--no-color", action="store_true", help="disable coloured output")

    parser = argparse.ArgumentParser(
        prog="netscope",
        description="NetScope: port scanning, host discovery, DNS and traceroute in one tool.",
        epilog=ETHICS_NOTE,
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    sub.required = True

    p = sub.add_parser(
        "scan",
        parents=[common],
        help="TCP port scan of one host",
        description="Concurrent TCP connect scan with optional banner grabbing.",
    )
    p.add_argument("host", help="hostname or IP address")
    p.add_argument(
        "-p",
        "--ports",
        default="top",
        help="ports, e.g. 22,80,8000-8100, 'top' or 'all' (default: top)",
    )
    p.add_argument(
        "-t",
        "--timeout",
        type=_positive_float,
        default=1.0,
        help="seconds to wait per port (default: 1.0)",
    )
    p.add_argument(
        "-w",
        "--workers",
        type=_positive_int,
        default=200,
        help="concurrent connections (default: 200)",
    )
    p.add_argument("-b", "--banner", action="store_true", help="grab service banners")
    p.add_argument("--show-closed", action="store_true", help="list closed and filtered ports too")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser(
        "sweep",
        parents=[common],
        help="find live hosts in a range",
        description="Discover responding hosts with ICMP ping or TCP probes.",
    )
    p.add_argument("network", help="CIDR (10.0.0.0/24), range (10.0.0.1-50) or address")
    p.add_argument(
        "-m",
        "--method",
        choices=("icmp", "tcp"),
        default="icmp",
        help="discovery method (default: icmp)",
    )
    p.add_argument(
        "-t",
        "--timeout",
        type=_positive_float,
        default=1.0,
        help="seconds to wait per host (default: 1.0)",
    )
    p.add_argument(
        "-w", "--workers", type=_positive_int, default=64, help="hosts probed at once (default: 64)"
    )
    p.add_argument("-r", "--resolve", action="store_true", help="look up hostnames of live hosts")
    p.add_argument(
        "--max-hosts",
        type=_positive_int,
        default=DEFAULT_MAX_HOSTS,
        help=f"refuse ranges larger than this (default: {DEFAULT_MAX_HOSTS})",
    )
    p.set_defaults(func=cmd_sweep)

    p = sub.add_parser(
        "dns",
        parents=[common],
        help="query DNS records",
        description="Query DNS directly. An IP address triggers a reverse (PTR) lookup.",
    )
    p.add_argument("name", help="domain name or IP address")
    p.add_argument(
        "-t",
        "--type",
        action="append",
        choices=sorted(dns.RECORD_TYPES),
        type=str.upper,
        help="record type; repeat for several (default: A AAAA MX NS TXT)",
    )
    p.add_argument("-s", "--server", help="nameserver to ask (default: system resolver)")
    p.add_argument(
        "--timeout",
        type=_positive_float,
        default=3.0,
        help="seconds to wait per query (default: 3.0)",
    )
    p.set_defaults(func=cmd_dns)

    p = sub.add_parser(
        "trace",
        parents=[common],
        help="trace the route to a host",
        description="UDP traceroute. Needs root/Administrator for raw sockets.",
    )
    p.add_argument("host", help="hostname or IPv4 address")
    p.add_argument(
        "-m",
        "--max-hops",
        type=_positive_int,
        default=30,
        help="give up after this many hops (default: 30)",
    )
    p.add_argument(
        "-q", "--probes", type=_positive_int, default=3, help="probes per hop (default: 3)"
    )
    p.add_argument(
        "-t",
        "--timeout",
        type=_positive_float,
        default=2.0,
        help="seconds to wait per probe (default: 2.0)",
    )
    p.add_argument("-n", "--no-resolve", action="store_true", help="do not look up hop hostnames")
    p.set_defaults(func=cmd_trace)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    args.color = not args.no_color and args.format == "table" and use_color()
    try:
        result = args.func(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130
    except (
        TargetError,
        dns.DNSError,
        sweep.SweepError,
        traceroute.TracerouteError,
        ValueError,
    ) as exc:
        print(f"netscope: error: {exc}", file=sys.stderr)
        return 1
    text = to_json(result) if args.format == "json" else str(result)
    try:
        print(text, flush=True)
    except BrokenPipeError:  # `| head` has seen enough
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # or Python complains again at exit
    if args.output:
        plain = text if args.format == "json" else _strip_ansi(text)
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(plain + "\n")
        except OSError as exc:
            print(f"netscope: error: cannot write {args.output}: {exc.strerror}", file=sys.stderr)
            return 1
    return 0


def _strip_ansi(text: str) -> str:
    return re.sub(r"\033\[[0-9;]*m", "", text)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
