"""Decide whether an address is public, and which side opened the socket."""

from __future__ import annotations

import ipaddress

# Windows default dynamic-port range since Vista. Connections from this range
# toward a well-known remote port are almost always outbound.
_EPHEMERAL_START = 49152

_CGNAT = ipaddress.ip_network("100.64.0.0/10")

# Remote (or listening) port -> short name used in the grid and the report.
PORT_NAMES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    123: "ntp",
    135: "rpc",
    137: "netbios",
    138: "netbios",
    139: "netbios",
    143: "imap",
    161: "snmp",
    162: "snmp-trap",
    179: "bgp",
    389: "ldap",
    443: "https",
    445: "smb",
    464: "kpasswd",
    500: "ipsec",
    514: "syslog",
    587: "submission",
    636: "ldaps",
    853: "dns-tls",
    873: "rsync",
    990: "ftps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1433: "mssql",
    1521: "oracle",
    1701: "l2tp",
    1723: "pptp",
    1883: "mqtt",
    2049: "nfs",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker-tls",
    3128: "proxy",
    3268: "gc",
    3269: "gc-ssl",
    3306: "mysql",
    3389: "rdp",
    3478: "stun",
    4500: "ipsec-nat",
    5060: "sip",
    5061: "sips",
    5222: "xmpp",
    5355: "llmnr",
    5432: "postgres",
    5601: "kibana",
    5671: "amqps",
    5672: "amqp",
    5722: "dfsr",
    5900: "vnc",
    5985: "winrm",
    5986: "winrm-https",
    6379: "redis",
    6443: "kubernetes",
    6514: "syslog-tls",
    8080: "http-alt",
    8161: "activemq-ui",
    8333: "bitcoin",
    8443: "https-alt",
    8530: "wsus",
    8531: "wsus-https",
    8883: "mqtts",
    9090: "prometheus",
    9092: "kafka",
    9200: "elasticsearch",
    9300: "es-transport",
    9389: "adws",
    9418: "git",
    9443: "https-alt",
    10250: "kubelet",
    11211: "memcached",
    15672: "rabbitmq-ui",
    27017: "mongodb",
    51820: "wireguard",
}

_ACTIVE_TCP = {
    "ESTABLISHED",
    "SYN_SENT",
    "SYN_RECV",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "CLOSE_WAIT",
    "LAST_ACK",
    "CLOSING",
}


def host_only(ip: str) -> str:
    """Strip an IPv6 zone id and surrounding brackets."""
    if not ip:
        return ""
    text = ip.strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    return text.split("%", 1)[0]


def parse_ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        addr = ipaddress.ip_address(host_only(ip))
    except ValueError:
        return None
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        return mapped
    return addr


def is_public_ip(ip: str) -> bool:
    """True when the address is allocated for use on the public Internet.

    Python 3.12 reports IPv4 multicast as global, and it reports CGNAT
    (100.64.0.0/10) as neither private nor global. Both are excluded here.
    """
    addr = parse_ip(ip)
    if addr is None:
        return False
    if (
        addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or addr.is_loopback
        or addr.is_link_local
        or getattr(addr, "is_site_local", False)
    ):
        return False
    if addr.version == 4 and addr in _CGNAT:
        return False
    return bool(addr.is_global)


def service_name(port: int) -> str:
    if not port:
        return ""
    return PORT_NAMES.get(port, "")


def _is_service_port(port: int) -> bool:
    return port in PORT_NAMES or (0 < port < 1024)


def direction(local_port: int, remote_port: int, state: str) -> str:
    """Best-effort guess at which side initiated the connection."""
    if state == "LISTEN" or not remote_port:
        return "listen"
    remote_svc = _is_service_port(remote_port)
    local_svc = _is_service_port(local_port)
    if remote_svc and not local_svc:
        return "outbound"
    if local_svc and not remote_svc:
        return "inbound"
    if local_port >= _EPHEMERAL_START and remote_port < _EPHEMERAL_START:
        return "outbound"
    if remote_port >= _EPHEMERAL_START and local_port < _EPHEMERAL_START:
        return "inbound"
    return "unknown"


def port_use(direction_name: str, local_port: int, remote_port: int) -> str:
    if direction_name == "inbound" or direction_name == "listen":
        return service_name(local_port)
    return service_name(remote_port)


def is_active(proto: str, state: str, remote_ip: str) -> bool:
    """Sockets that are in a conversation, not leftover or merely listening."""
    if proto == "UDP":
        return bool(remote_ip)
    return state in _ACTIVE_TCP
