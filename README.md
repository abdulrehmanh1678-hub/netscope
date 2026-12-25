# NetScope

[![CI](https://github.com/abdulrehmanh1678-hub/netscope/actions/workflows/ci.yml/badge.svg)](https://github.com/abdulrehmanh1678-hub/netscope/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

**Port scanning, host discovery, DNS and traceroute in one command-line tool, written from scratch in pure Python.**

NetScope has no third-party dependencies. The DNS client builds and parses raw DNS packets itself, the traceroute reads ICMP straight off a raw socket, and the scanner runs hundreds of TCP handshakes at once with a thread pool. It is meant both as a useful everyday tool and as a readable reference for how these protocols work on the wire.

> **Ethical use.** Only scan hosts and networks that you own or have written permission to test. Unauthorised scanning can break the law and the terms of your network provider. See [Responsible use](#responsible-use).

## Features

| Command | What it does | How it works |
| --- | --- | --- |
| `netscope scan` | Concurrent TCP port scan with service names and banner grabbing | TCP connect scan on a thread pool; classifies ports as open, closed or filtered; sends an HTTP `HEAD` to services that stay silent |
| `netscope sweep` | Finds live hosts in a CIDR block or address range | ICMP echo through the system `ping`, or TCP probes to common ports where ICMP is blocked |
| `netscope dns` | Queries A, AAAA, MX, NS, TXT, CNAME, SOA, SRV, CAA and PTR records | Hand-written RFC 1035 client: EDNS0, name compression, UDP with automatic TCP fallback on truncation |
| `netscope trace` | Traces the route to a host hop by hop | UDP probes with rising TTL; matches ICMP *Time Exceeded* / *Port Unreachable* replies to each probe by port |

Every command prints an aligned, coloured table or, with `-f json`, machine-readable JSON you can pipe into `jq` or save with `-o`.

## Installation

```bash
git clone https://github.com/abdulrehmanh1678-hub/netscope.git
cd netscope
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
netscope --version
```

You can also run it without installing: `python -m netscope --help` from the `src` folder.

## Usage

The outputs below are illustrative examples; addresses, timings and banners will differ on your network.

### Port scan

```console
$ netscope scan scanme.nmap.org -p 22,80,443,9929 --banner
Scan of scanme.nmap.org (45.33.32.156): 4 ports in 1.02s, 3 open, 1 closed, 0 filtered

PORT  STATE  SERVICE  RTT(ms)  BANNER
----  -----  -------  -------  ------------------------------------------------
22    open   ssh      182.4    SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
80    open   http     181.9    HTTP/1.1 200 OK (Apache/2.4.7 (Ubuntu))
9929  open   unknown  183.0    -
```

Port lists accept single ports, ranges and presets, combined with commas:

```bash
netscope scan 192.168.1.10                     # the built-in "top" list of common services
netscope scan 192.168.1.10 -p 1-1024           # a range
netscope scan 192.168.1.10 -p 22,80,8000-8100  # mixed
netscope scan 192.168.1.10 -p all -w 500       # every port, 500 connections at once
netscope scan 192.168.1.10 --show-closed       # list closed and filtered ports too
```

`scanme.nmap.org` is a host the Nmap project provides for exactly this kind of testing.

### Host discovery

```console
$ netscope sweep 192.168.1.0/24 --resolve
Sweep of 192.168.1.0/24 (icmp): 4 of 254 hosts up in 2.31s

HOST           RTT(ms)  HOSTNAME
-------------  -------  -------------
192.168.1.1    0.61     router.lan
192.168.1.20   4.12     laptop.lan
192.168.1.33   9.87     -
192.168.1.104  3.50     printer.lan
```

```bash
netscope sweep 10.0.0.1-50 --method tcp   # where ICMP is filtered
netscope sweep 10.0.0.0/22 --max-hosts 1024
```

Ranges larger than 4096 hosts are refused unless you raise `--max-hosts`, so a typo like `/8` doesn't start a scan of 16 million addresses.

### DNS

```console
$ netscope dns github.com -t MX -t TXT
MX github.com
NAME         TYPE  TTL   VALUE
-----------  ----  ----  ----------------------------
github.com.  MX    3600  1 aspmx.l.google.com.
github.com.  MX    3600  5 alt1.aspmx.l.google.com.

TXT github.com
NAME         TYPE  TTL   VALUE
-----------  ----  ----  ----------------------------
github.com.  TXT   3600  "v=spf1 ip4:192.30.252.0/22 ..."
...

$ netscope dns 8.8.8.8          # reverse (PTR) lookup
$ netscope dns example.com -s 1.1.1.1 -f json
```

Without `-t`, NetScope asks for A, AAAA, MX, NS and TXT. It uses the first nameserver in `/etc/resolv.conf`; on systems without one, set `NETSCOPE_NAMESERVER` or pass `-s`.

### Traceroute

```console
$ sudo netscope trace 1.1.1.1 -q 2
Route to 1.1.1.1 (1.1.1.1): reached in 6 hops

HOP  ADDRESS        HOSTNAME              RTT(ms)
---  -------------  --------------------  -----------
1    192.168.1.1    router.lan            0.84  0.71
2    10.20.0.1      -                     6.10  5.92
3    *              -                     *  *
4    72.14.215.85   -                     12.30  12.11
5    108.170.248.1  -                     13.02  12.97
6    1.1.1.1        one.one.one.one       12.88  12.79
```

Reading ICMP needs a raw socket, so `trace` must run with `sudo` (Linux and macOS) or as Administrator. On Linux you can grant just that capability instead with `sudo setcap cap_net_raw+ep <path-to-python>`, but note that this lets every script run by that interpreter open raw sockets, so prefer a dedicated virtual-environment copy of Python.

### JSON output

All commands accept `-f json` and `-o FILE`:

```bash
netscope scan 10.0.0.5 -p 1-1024 -f json | jq '.results[] | select(.state=="open") | .port'
netscope sweep 10.0.0.0/24 -f json -o hosts.json
```

## How it works

### Port states

A TCP connect scan finishes the full three-way handshake, so it works without special privileges on every operating system.

* **open**: the handshake completed (`SYN`, `SYN-ACK`, `ACK`).
* **closed**: the host answered with a reset (`RST`), so it is up but nothing listens there.
* **filtered**: nothing came back before the timeout, which usually means a firewall dropped the packet.

### The DNS client

`netscope/dns.py` builds each query byte by byte: a 12-byte header with the *recursion desired* flag, the question name encoded as length-prefixed labels, and an EDNS0 `OPT` record that allows replies up to 1232 bytes. Replies are decoded field by field, following compression pointers (with loop protection) and decoding each record type into readable text. If the server sets the *truncated* bit, the query is repeated over TCP with the two-byte length prefix RFC 1035 requires.

### Traceroute

Each probe goes to its own UDP port (33434 and up). Routers that drop a probe send back ICMP *Time Exceeded*, and the destination answers ICMP *Port Unreachable*. Both messages quote the original IP and UDP headers, so NetScope reads the quoted destination port to match every reply to the probe that caused it, and ignores unrelated ICMP traffic. A router that won't pass a probe on answers *Destination Unreachable* itself; the trace then stops and gives its reason, for example `not reached in 4 hops: 10.0.0.9 says a filter prohibits it`.

## Next to nmap, dig and traceroute

[`tests/lab`](tests/lab) starts a small network of containers and compares every command with the tool that it takes after. The network has open, closed, silent and rejected ports, a host that ignores ping, a DNS zone with awkward records, and a router that refuses to pass some packets on.

| Command | Compared with | What has to be the same | Result |
| --- | --- | --- | --- |
| `scan` | nmap | the state of 1,029 ports | the same |
| `sweep` | nmap | who is up, by ping and by TCP | the same |
| `dns` | dig | status, names, TTLs and values of 19 lookups | the same |
| `trace` | traceroute | every hop, and whether the host was reached | the same |

The first run found 4 of the 26 comparisons wrong. A trace reported a host as reached when a router had refused the way, and records with quotes or control characters were printed as they came. All 26 agree now, and GitHub Actions repeats them on every push. The one difference on purpose is that NetScope shows `é` where dig writes `\195\169`.

```bash
docker compose -f tests/lab/compose.yaml up -d --wait
docker compose -f tests/lab/compose.yaml exec probe python3 tests/lab/compare.py
docker compose -f tests/lab/compose.yaml down
```

Nmap does far more, and does it faster: all 65,535 ports of a container took it 2 seconds, and NetScope 16.

## Project layout

```
src/netscope/
├── cli.py         # argparse interface and table formatting
├── scanner.py     # concurrent TCP connect scanner and banner grabbing
├── sweep.py       # ICMP / TCP host discovery
├── dns.py         # raw DNS wire-protocol client
├── traceroute.py  # raw-socket UDP traceroute
├── targets.py     # port specs, CIDR / range expansion, name resolution
├── services.py    # port-to-service table
├── parallel.py    # many probes at once, within the system's limits
└── output.py      # tables, colours and JSON
tests/             # 142 pytest tests; nothing leaves this machine
tests/lab/         # a network of containers to compare with nmap, dig and traceroute
```

## Development

```bash
pip install -e ".[dev]"
pytest --cov=netscope     # nothing leaves this machine
ruff check src tests && ruff format --check src tests
```

GitHub Actions runs the linter and the test suite on Linux, macOS and Windows with Python 3.10 to 3.13 for every push and pull request.

## Responsible use

NetScope is built for learning, for administering your own networks and for authorised security assessments. Before you scan anything:

* Scan only systems you own, or for which you have explicit written permission.
* Respect the rules of your school, employer or internet provider; many forbid scanning on their networks.
* Keep concurrency and timeouts reasonable so you don't disrupt the services you test.

The author accepts no liability for misuse.

## License

[MIT](LICENSE) © 2026 Abdul Rehman Haider
