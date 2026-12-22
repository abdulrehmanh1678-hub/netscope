"""Well-known TCP service names and port presets."""

from __future__ import annotations

import socket

#: Common TCP services. Used before falling back to the system services file
#: so results are consistent across operating systems.
COMMON_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    67: "dhcp",
    69: "tftp",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    179: "bgp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    515: "printer",
    548: "afp",
    554: "rtsp",
    587: "submission",
    631: "ipp",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1433: "ms-sql",
    1521: "oracle",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    3000: "dev-http",
    3306: "mysql",
    3389: "rdp",
    4444: "metasploit",
    5000: "upnp",
    5060: "sip",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm-tls",
    6379: "redis",
    6443: "kubernetes",
    6667: "irc",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-proxy",
    8081: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
    9000: "http-alt",
    9090: "prometheus",
    9200: "elasticsearch",
    9418: "git",
    11211: "memcached",
    27017: "mongodb",
}

#: A compact preset covering the services most often found on real networks.
TOP_PORTS: tuple[int, ...] = tuple(sorted(COMMON_SERVICES))

#: Ports where a short HTTP request is needed to make the server talk.
HTTP_PORTS: frozenset[int] = frozenset(
    {80, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200}
)


def service_name(port: int) -> str:
    """Return a best-effort service name for a TCP ``port``.

    The built-in table is consulted first, then the operating system's
    services database. Unknown ports return ``"unknown"``.
    """
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except (OSError, OverflowError):
        return "unknown"
