"""List processes on this Windows computer that are connected to public IP addresses.

Run this on the WSS Monitoring Server (an elevated command prompt sees every
process command line):

    python wss_public_connections.py
    python wss_public_connections.py --html report.html --csv report.csv
    python wss_public_connections.py --json
    python wss_public_connections.py --include-inbound
    python wss_public_connections.py --self-test

The report answers two questions for each process: what the process is
(executable description, user, command line) and what it is doing right now
(the public TCP endpoints it has open, with the registered service name for
each port). Packet contents are not inspected. UDP is omitted because the
Windows TCP/IP table does not record a remote address for UDP endpoints.

"Public" means a globally routable address. Private, loopback, link-local,
CGNAT (100.64.0.0/10), multicast, and documentation ranges are left out.
"Going to" means this computer opened the connection, or both ports are
ephemeral so the direction is only a peer relationship. Inbound connections
from public clients are counted and hidden unless --include-inbound is set.
"""

from __future__ import annotations

import argparse
import csv
import ctypes
import html
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, wait
from ctypes import wintypes
from dataclasses import asdict, dataclass, field
from datetime import datetime

__version__ = "1.0.0"

AF_INET = 2
AF_INET6 = 23
NO_ERROR = 0
ERROR_INSUFFICIENT_BUFFER = 122
TCP_TABLE_OWNER_PID_ALL = 5
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
TOKEN_QUERY = 0x0008
TOKEN_USER = 1

TCP_STATES = {
    1: "CLOSED",
    2: "LISTEN",
    3: "SYN_SENT",
    4: "SYN_RCVD",
    5: "ESTABLISHED",
    6: "FIN_WAIT1",
    7: "FIN_WAIT2",
    8: "CLOSE_WAIT",
    9: "CLOSING",
    10: "LAST_ACK",
    11: "TIME_WAIT",
    12: "DELETE_TCB",
}

# Active conversations only. LISTEN has no remote peer.
ACTIVE_STATES = {
    "SYN_SENT",
    "SYN_RCVD",
    "ESTABLISHED",
    "FIN_WAIT1",
    "FIN_WAIT2",
    "CLOSE_WAIT",
    "CLOSING",
    "LAST_ACK",
    "TIME_WAIT",
    "DELETE_TCB",
}

# Registered service names. These describe the port, not the payload.
SERVICES = {
    20: "FTP data",
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    88: "Kerberos",
    110: "POP3",
    123: "NTP",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    500: "IKE",
    514: "syslog",
    587: "SMTP submission",
    636: "LDAPS",
    853: "DNS over TLS",
    993: "IMAPS",
    995: "POP3S",
    1433: "SQL Server",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5671: "AMQPS",
    5672: "AMQP",
    5985: "WinRM",
    5986: "WinRM HTTPS",
    6443: "Kubernetes API",
    8080: "HTTP alternate",
    8443: "HTTPS alternate",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

# Explicitly not a public destination, even if a Python build's
# ipaddress.is_global disagrees.
NON_PUBLIC = tuple(
    ipaddress.ip_network(item)
    for item in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "64:ff9b::/96",
        "100::/64",
        "2001:2::/48",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

_SECRET = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)"
    r"\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
)
_SECRET_FLAG = re.compile(r"(?i)((?:--password|--secret|--token)\s+)(\S+)")
_JAR = re.compile(r"[^\s\"']+\.jar", re.IGNORECASE)

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
version = ctypes.WinDLL("version", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class TOKEN_USER_STRUCT(ctypes.Structure):
    _fields_ = [("User", SID_AND_ATTRIBUTES)]


kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

iphlpapi.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.BOOL,
    wintypes.ULONG,
    ctypes.c_int,
    wintypes.ULONG,
]
iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

advapi32.OpenProcessToken.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.HANDLE),
]
advapi32.OpenProcessToken.restype = wintypes.BOOL
advapi32.GetTokenInformation.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
advapi32.GetTokenInformation.restype = wintypes.BOOL
advapi32.LookupAccountSidW.argtypes = [
    wintypes.LPCWSTR,
    ctypes.c_void_p,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(wintypes.DWORD),
]
advapi32.LookupAccountSidW.restype = wintypes.BOOL

version.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
version.GetFileVersionInfoSizeW.restype = wintypes.DWORD
version.GetFileVersionInfoW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.c_void_p,
]
version.GetFileVersionInfoW.restype = wintypes.BOOL
version.VerQueryValueW.argtypes = [
    ctypes.c_void_p,
    wintypes.LPCWSTR,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wintypes.UINT),
]
version.VerQueryValueW.restype = wintypes.BOOL

shell32.IsUserAnAdmin.argtypes = []
shell32.IsUserAnAdmin.restype = wintypes.BOOL


@dataclass
class Connection:
    pid: int
    state: str
    direction: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    service: str
    remote_name: str = ""

    @property
    def local_endpoint(self) -> str:
        return _endpoint(self.local_ip, self.local_port)

    @property
    def remote_endpoint(self) -> str:
        return _endpoint(self.remote_ip, self.remote_port)


@dataclass
class ProcessRecord:
    pid: int
    name: str
    path: str
    user: str
    command_line: str
    description: str
    product: str
    company: str
    started: str
    parent_pid: int = 0
    parent_name: str = ""
    services: list[str] = field(default_factory=list)
    service_account: str = ""
    service_command: str = ""
    launcher_path: str = ""
    service_via_parent: bool = False
    connections: list[Connection] = field(default_factory=list)
    activity: str = ""
    summary: str = ""

    @property
    def identity(self) -> str:
        file_parts: list[str] = []
        for value in (self.description, self.product, self.company):
            if value and value not in file_parts:
                file_parts.append(value)
        file_identity = ", ".join(file_parts)
        if self.services:
            if len(self.services) == 1:
                service_identity = self.services[0]
            else:
                service_identity = "services " + "; ".join(self.services)
            if file_identity and file_identity.lower() not in service_identity.lower():
                return f"{service_identity} — {file_identity}"
            return service_identity
        return file_identity or self.name or f"PID {self.pid}"


@dataclass
class Report:
    system_name: str
    computer: str
    collected_at: str
    elevated: bool
    hidden_inbound: int
    notes: list[str]
    processes: list[ProcessRecord]
    unattributed: list[Connection] = field(default_factory=list)

    @property
    def connection_count(self) -> int:
        return sum(len(item.connections) for item in self.processes)


def _endpoint(ip: str, port: int) -> str:
    if ":" in ip:
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = (value or "").split("%", 1)[0].strip()
    if not text:
        return None
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def is_public_address(value: str) -> bool:
    """True when the address is globally routable."""
    parsed = parse_ip(value)
    if parsed is None:
        return False
    if any(parsed in network for network in NON_PUBLIC):
        return False
    return bool(parsed.is_global)


def canonical(value: str) -> str:
    parsed = parse_ip(value)
    if parsed is None:
        return value
    return parsed.compressed


def classify_direction(local_port: int, remote_port: int, state: str, ephemeral_start: int) -> str:
    """Return outbound, inbound, or peer.

    Outbound means this host connected toward the remote address.
    Inbound means a remote host connected to a local listening port.
    Peer means both ports are ephemeral, so which side connected is not visible.
    """
    if state == "SYN_SENT":
        return "outbound"
    if state == "SYN_RCVD":
        return "inbound"
    local_dynamic = local_port >= ephemeral_start
    remote_dynamic = remote_port >= ephemeral_start
    if local_dynamic and not remote_dynamic:
        return "outbound"
    if remote_dynamic and not local_dynamic:
        return "inbound"
    if local_dynamic and remote_dynamic:
        return "peer"
    if remote_port < 1024 <= local_port:
        return "outbound"
    if local_port < 1024 <= remote_port:
        return "inbound"
    return "peer"


def service_name(port: int) -> str:
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return f"TCP {port}"


def redact_secrets(text: str) -> str:
    if not text:
        return ""
    cleaned = _SECRET.sub(r"\1***", text)
    return _SECRET_FLAG.sub(r"\1***", cleaned)


def service_executable(path_name: str) -> str:
    """Return the executable path from a Windows service PathName."""
    text = (path_name or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 1:
            return text[1:end]
        return ""
    return text.split(" ")[0]


def decode_port(value: int) -> int:
    return socket.ntohs(value & 0xFFFF)


def decode_ipv4(value: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", value))


def _tcp_table(family: int) -> bytes:
    size = wintypes.DWORD(65536)
    for _ in range(8):
        buffer = ctypes.create_string_buffer(size.value)
        result = iphlpapi.GetExtendedTcpTable(
            ctypes.cast(buffer, ctypes.c_void_p),
            ctypes.byref(size),
            False,
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
        if result == NO_ERROR:
            return buffer.raw[: size.value]
        if result != ERROR_INSUFFICIENT_BUFFER:
            raise OSError(result, f"GetExtendedTcpTable failed ({result})")
    raise OSError("GetExtendedTcpTable buffer size did not settle")


def tcp_connections() -> list[dict]:
    rows: list[dict] = []
    ipv4 = _tcp_table(AF_INET)
    count = struct.unpack_from("<I", ipv4, 0)[0] if len(ipv4) >= 4 else 0
    row_size = struct.calcsize("<IIIIII")
    offset = 4
    for _ in range(count):
        if offset + row_size > len(ipv4):
            break
        state, local_addr, local_port, remote_addr, remote_port, pid = struct.unpack_from(
            "<IIIIII", ipv4, offset
        )
        offset += row_size
        rows.append(
            {
                "pid": pid,
                "state": TCP_STATES.get(state, str(state)),
                "local_ip": decode_ipv4(local_addr),
                "local_port": decode_port(local_port),
                "remote_ip": decode_ipv4(remote_addr),
                "remote_port": decode_port(remote_port),
            }
        )

    ipv6 = _tcp_table(AF_INET6)
    count = struct.unpack_from("<I", ipv6, 0)[0] if len(ipv6) >= 4 else 0
    row_format = "<16sII16sIIII"
    row_size = struct.calcsize(row_format)
    offset = 4
    for _ in range(count):
        if offset + row_size > len(ipv6):
            break
        (
            local_addr,
            _local_scope,
            local_port,
            remote_addr,
            _remote_scope,
            remote_port,
            state,
            pid,
        ) = struct.unpack_from(row_format, ipv6, offset)
        offset += row_size
        rows.append(
            {
                "pid": pid,
                "state": TCP_STATES.get(state, str(state)),
                "local_ip": socket.inet_ntop(socket.AF_INET6, local_addr),
                "local_port": decode_port(local_port),
                "remote_ip": socket.inet_ntop(socket.AF_INET6, remote_addr),
                "remote_port": decode_port(remote_port),
            }
        )
    return rows


def is_elevated() -> bool:
    try:
        return bool(shell32.IsUserAnAdmin())
    except OSError:
        return False


def process_image(pid: int) -> str:
    if pid in (0, 4):
        return ""
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        length = wintypes.DWORD(len(buffer))
        if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(length)):
            return ""
        return buffer.value
    finally:
        kernel32.CloseHandle(handle)


def process_user(pid: int) -> str:
    if pid in (0, 4):
        return "NT AUTHORITY\\SYSTEM" if pid == 4 else ""
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    token = wintypes.HANDLE()
    try:
        if not advapi32.OpenProcessToken(handle, TOKEN_QUERY, ctypes.byref(token)):
            return ""
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, TOKEN_USER, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            return ""
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            token, TOKEN_USER, buffer, needed.value, ctypes.byref(needed)
        ):
            return ""
        user = ctypes.cast(buffer, ctypes.POINTER(TOKEN_USER_STRUCT)).contents
        name = ctypes.create_unicode_buffer(256)
        domain = ctypes.create_unicode_buffer(256)
        name_len = wintypes.DWORD(len(name))
        domain_len = wintypes.DWORD(len(domain))
        use = wintypes.DWORD()
        ok = advapi32.LookupAccountSidW(
            None,
            user.User.Sid,
            name,
            ctypes.byref(name_len),
            domain,
            ctypes.byref(domain_len),
            ctypes.byref(use),
        )
        if not ok and ctypes.get_last_error() == ERROR_INSUFFICIENT_BUFFER:
            name = ctypes.create_unicode_buffer(max(name_len.value, 1))
            domain = ctypes.create_unicode_buffer(max(domain_len.value, 1))
            name_len = wintypes.DWORD(len(name))
            domain_len = wintypes.DWORD(len(domain))
            ok = advapi32.LookupAccountSidW(
                None,
                user.User.Sid,
                name,
                ctypes.byref(name_len),
                domain,
                ctypes.byref(domain_len),
                ctypes.byref(use),
            )
        if not ok:
            return ""
        if domain.value:
            return f"{domain.value}\\{name.value}"
        return name.value
    finally:
        if token:
            kernel32.CloseHandle(token)
        kernel32.CloseHandle(handle)


def _version_value(block: bytes, lang: int, codepage: int, key: str) -> str:
    sub_block = f"\\StringFileInfo\\{lang:04x}{codepage:04x}\\{key}"
    pointer = ctypes.c_void_p()
    length = wintypes.UINT()
    if not version.VerQueryValueW(block, sub_block, ctypes.byref(pointer), ctypes.byref(length)):
        return ""
    if not pointer.value or length.value == 0:
        return ""
    return ctypes.wstring_at(pointer.value, length.value).rstrip("\x00").strip()


def file_details(path: str) -> dict[str, str]:
    empty = {"description": "", "product": "", "company": ""}
    if not path or not os.path.exists(path):
        return empty
    ignored = wintypes.DWORD(0)
    size = version.GetFileVersionInfoSizeW(path, ctypes.byref(ignored))
    if not size:
        return empty
    block = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(path, 0, size, block):
        return empty
    pointer = ctypes.c_void_p()
    length = wintypes.UINT()
    if not version.VerQueryValueW(
        block, "\\VarFileInfo\\Translation", ctypes.byref(pointer), ctypes.byref(length)
    ):
        return empty
    if not pointer.value or length.value < 4:
        return empty
    raw = ctypes.string_at(pointer.value, length.value)
    languages = [struct.unpack_from("<HH", raw, index) for index in range(0, len(raw) - 3, 4)]
    languages.sort(key=lambda item: 0 if item[0] == 0x0409 else 1)
    details = empty
    for lang, codepage in languages:
        details = {
            "description": _version_value(block, lang, codepage, "FileDescription"),
            "product": _version_value(block, lang, codepage, "ProductName"),
            "company": _version_value(block, lang, codepage, "CompanyName"),
        }
        if any(details.values()):
            return details
    return details


def _powershell_exe() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def query_process_inventory() -> tuple[dict[int, dict], dict[int, list[dict]], set[str], str]:
    """Return processes, running services by pid, this host's addresses, and any warning."""
    script = r"""
param([Parameter(Mandatory=$true)][string]$OutPath)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$warning = $null
$processes = @()
try {
    $processes = @(Get-CimInstance Win32_Process | ForEach-Object {
        [PSCustomObject]@{
            ProcessId = [int]$_.ProcessId
            ParentProcessId = [int]$_.ParentProcessId
            Name = $_.Name
            ExecutablePath = $_.ExecutablePath
            CommandLine = $_.CommandLine
            Started = $(if ($_.CreationDate) { $_.CreationDate.ToString('yyyy-MM-dd HH:mm:ss') } else { $null })
        }
    })
} catch {
    $warning = $_.Exception.Message
}
$services = @()
try {
    $services = @(Get-CimInstance Win32_Service | Where-Object { $_.State -eq 'Running' -and $_.ProcessId -gt 0 } | ForEach-Object {
        [PSCustomObject]@{
            ProcessId = [int]$_.ProcessId
            Name = $_.Name
            DisplayName = $_.DisplayName
            StartName = $_.StartName
            PathName = $_.PathName
        }
    })
} catch {
    if (-not $warning) { $warning = $_.Exception.Message }
}
$addresses = @()
try {
    $addresses = @(Get-NetIPAddress -ErrorAction Stop | Select-Object -ExpandProperty IPAddress)
} catch {
    if (-not $warning) { $warning = $_.Exception.Message }
}
$payload = [PSCustomObject]@{
    warning = $warning
    processes = $processes
    services = $services
    addresses = $addresses
}
$json = $payload | ConvertTo-Json -Depth 6 -Compress
Set-Content -LiteralPath $OutPath -Value $json -Encoding UTF8
"""
    warning = ""
    processes: dict[int, dict] = {}
    services: dict[int, list[dict]] = {}
    addresses: set[str] = set()
    ps1_path = ""
    json_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".ps1", delete=False, encoding="utf-8"
        ) as handle:
            handle.write(script)
            ps1_path = handle.name
        json_handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        json_path = json_handle.name
        json_handle.close()
        completed = subprocess.run(
            [
                _powershell_exe(),
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                ps1_path,
                json_path,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
            check=False,
        )
        if completed.returncode != 0 or not os.path.exists(json_path) or os.path.getsize(json_path) == 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            return {}, {}, set(), detail or f"PowerShell exited {completed.returncode}"
        with open(json_path, encoding="utf-8-sig") as handle:
            payload = json.load(handle)
        warning = payload.get("warning") or ""
        for item in _as_list(payload.get("processes")):
            if not isinstance(item, dict) or item.get("ProcessId") is None:
                continue
            processes[int(item["ProcessId"])] = {
                "name": item.get("Name") or "",
                "parent": int(item.get("ParentProcessId") or 0),
                "path": item.get("ExecutablePath") or "",
                "command": item.get("CommandLine") or "",
                "started": item.get("Started") or "",
            }
        for item in _as_list(payload.get("services")):
            if not isinstance(item, dict) or not item.get("ProcessId"):
                continue
            services.setdefault(int(item["ProcessId"]), []).append(
                {
                    "name": item.get("Name") or "",
                    "display": item.get("DisplayName") or item.get("Name") or "",
                    "account": item.get("StartName") or "",
                    "path": item.get("PathName") or "",
                }
            )
        for address in _as_list(payload.get("addresses")):
            if isinstance(address, str):
                parsed = canonical(address)
                if parsed:
                    addresses.add(parsed)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        warning = str(exc)
    finally:
        for path in (ps1_path, json_path):
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
    return processes, services, addresses, warning


def resolve_names(addresses: list[str], budget: float) -> dict[str, str]:
    if not addresses or budget <= 0:
        return {}
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(1.5)

    def lookup(ip: str) -> str:
        try:
            name, _aliases, _ips = socket.gethostbyaddr(ip)
        except OSError:
            return ""
        if not name or name == ip:
            return ""
        return name

    found: dict[str, str] = {}
    pool = ThreadPoolExecutor(max_workers=min(32, len(addresses)))
    try:
        futures = {pool.submit(lookup, ip): ip for ip in addresses}
        done, pending = wait(futures, timeout=budget)
        for future in done:
            ip = futures[future]
            try:
                found[ip] = future.result()
            except Exception:
                found[ip] = ""
        for future in pending:
            future.cancel()
            found[futures[future]] = ""
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        socket.setdefaulttimeout(previous)
    return found


def _launched_jar(command: str) -> str:
    match = _JAR.search(command or "")
    if not match:
        return ""
    return os.path.basename(match.group(0))


STATE_PLAIN = {
    "ESTABLISHED": "the session is open",
    "SYN_SENT": "this computer is still trying to open the connection",
    "SYN_RCVD": "a remote computer is opening a connection to this host",
    "CLOSE_WAIT": "the remote side has closed the connection and this process has not finished closing its end",
    "TIME_WAIT": "the connection is already closed and is waiting to expire",
    "FIN_WAIT1": "this process has started to close the connection",
    "FIN_WAIT2": "this process is waiting for the remote side to finish closing",
    "LAST_ACK": "this process is waiting for the last close acknowledgement",
    "CLOSING": "both sides are closing the connection",
}


def _role_sentence(process: ProcessRecord) -> str:
    if not process.services:
        return ""
    names = ", ".join(process.services)
    account = f", running as {process.service_account}" if process.service_account else ""
    if process.service_via_parent:
        parent = process.parent_name or "its parent"
        label = "Windows service" if len(process.services) == 1 else "Windows services"
        return (
            f"It was started by {parent} (PID {process.parent_pid}), "
            f"which is the {label} {names}{account}."
        )
    if len(process.services) == 1:
        return f"This process is the Windows service {names}{account}."
    return (
        f"This process hosts Windows services: {names}{account}. "
        "The TCP table does not say which of those services owns each socket."
    )


def _state_sentence(connections: list[Connection]) -> str:
    counts = Counter(item.state for item in connections)
    if len(counts) == 1:
        state = next(iter(counts))
        meaning = STATE_PLAIN.get(state)
        if meaning:
            return f"Connection state is {state}: {meaning}."
        return f"Connection state is {state}."
    bits = [f"{count} {state}" for state, count in counts.most_common()]
    return "Connection states: " + ", ".join(bits) + "."


def _subject(process: ProcessRecord) -> str:
    """Short name used in the activity sentence."""
    if len(process.services) == 1:
        service = process.services[0]
        if process.name and process.name.lower() not in service.lower():
            return f"{service} ({process.name})"
        return service
    if process.description and process.description.lower() != (process.name or "").lower():
        return f"{process.description} ({process.name})" if process.name else process.description
    return process.name or f"PID {process.pid}"


def describe_activity(process: ProcessRecord) -> tuple[str, str]:
    connections = process.connections
    hosts = {item.remote_ip for item in connections}
    directions = Counter(item.direction for item in connections)
    ports = Counter((item.remote_port, item.service) for item in connections)
    port_bits = []
    for (port, service), count in ports.most_common():
        if service.startswith("TCP "):
            label = f"port {port}"
        else:
            label = f"port {port} ({service})"
        if count > 1:
            label = f"{label} x{count}"
        port_bits.append(label)
    direction_bits = []
    for name in ("outbound", "peer", "inbound"):
        if directions[name]:
            direction_bits.append(f"{directions[name]} {name}")
    who = _subject(process)
    connection_word = "connection" if len(connections) == 1 else "connections"
    host_word = "host" if len(hosts) == 1 else "hosts"
    summary = (
        f"{who}: {len(connections)} {connection_word} to {len(hosts)} public {host_word}"
        + (f" via {', '.join(port_bits[:4])}" if port_bits else "")
    )
    sentences = [
        (
            f"{who} has {len(connections)} TCP connection"
            f"{'' if len(connections) == 1 else 's'} to {len(hosts)} public "
            f"address{'es' if len(hosts) != 1 else ''} "
            f"({', '.join(direction_bits)})."
        )
    ]
    if port_bits:
        sentences.append("Remote ports: " + ", ".join(port_bits) + ".")
    sentences.append(_state_sentence(connections))
    role = _role_sentence(process)
    if role:
        sentences.append(role)
    destinations = []
    seen: set[str] = set()
    for item in connections:
        label = item.remote_name or item.remote_ip
        text = f"{label}:{item.remote_port}"
        if text in seen:
            continue
        seen.add(text)
        destinations.append(text)
    if destinations:
        shown = destinations[:6]
        extra = len(destinations) - len(shown)
        tail = f", and {extra} more" if extra else ""
        sentences.append("Destinations include " + ", ".join(shown) + tail + ".")
    jar = _launched_jar(process.command_line)
    if jar:
        sentences.append(f"The command line launches {jar}.")
    elif process.command_line:
        sentences.append("The command line is included below.")
    elif process.service_command:
        sentences.append(
            "The process command line was not readable. The Windows service command is included below."
        )
    else:
        sentences.append("The command line was not available.")
    return summary, " ".join(sentences)


def name_matches(process: ProcessRecord, wanted: list[str]) -> bool:
    if not wanted:
        return True
    haystacks = {
        (process.name or "").lower(),
        os.path.basename(process.path or "").lower(),
        (process.parent_name or "").lower(),
    }
    haystacks.update(item.lower() for item in process.services)
    for item in wanted:
        needle = item.lower().strip()
        if not needle:
            continue
        if any(needle == hay or needle in hay for hay in haystacks if hay):
            return True
    return False


def _ancestor_service(
    pid: int, inventory: dict[int, dict], services: dict[int, list[dict]]
) -> tuple[int, str, list[dict]]:
    """Return the parent process when that parent is the Windows service for this process.

    svchost is excluded. It launches many unrelated programs, so its service list
    does not describe those children. A direct parent such as ManageEngine's
    wrapper.exe or Splashtop's SRService.exe does.
    """
    parent = inventory.get(pid, {}).get("parent") or 0
    if not parent:
        return 0, "", []
    parent_name = inventory.get(parent, {}).get("name") or ""
    if parent_name.lower() == "svchost.exe":
        return 0, "", []
    hosted = services.get(parent) or []
    if not hosted:
        return 0, "", []
    return parent, parent_name, hosted


def _matching_service_path(process_name: str, hosted: list[dict]) -> str:
    for item in hosted:
        executable = service_executable(item.get("path") or "")
        if executable and os.path.basename(executable).lower() == process_name.lower():
            return executable
    return ""


def collect(options: argparse.Namespace) -> Report:
    inventory, services, own_addresses, inventory_warning = query_process_inventory()
    detail_cache: dict[str, dict[str, str]] = {}
    wanted_names: list[str] = []
    for item in options.process or []:
        wanted_names.extend(part.strip() for part in item.split(",") if part.strip())
    wanted_pids = set(options.pid or [])

    candidates: list[Connection] = []
    for row in tcp_connections():
        if row["state"] not in ACTIVE_STATES:
            continue
        if not is_public_address(row["remote_ip"]):
            continue
        if canonical(row["remote_ip"]) in own_addresses:
            continue
        direction = classify_direction(
            row["local_port"],
            row["remote_port"],
            row["state"],
            options.ephemeral_start,
        )
        candidates.append(
            Connection(
                pid=row["pid"],
                state=row["state"],
                direction=direction,
                local_ip=row["local_ip"],
                local_port=row["local_port"],
                remote_ip=row["remote_ip"],
                remote_port=row["remote_port"],
                service=service_name(row["remote_port"]),
            )
        )

    by_pid: dict[int, ProcessRecord] = {}
    unattributed: list[Connection] = []
    for connection in candidates:
        if connection.pid == 0:
            unattributed.append(connection)
            continue
        record = by_pid.get(connection.pid)
        if record is None:
            info = inventory.get(connection.pid, {})
            name = info.get("name") or ""
            direct = services.get(connection.pid) or []
            ancestor_pid, ancestor_name, ancestor = _ancestor_service(
                connection.pid, inventory, services
            )
            hosted = direct or ancestor
            via_parent = not direct and bool(ancestor)
            path = info.get("path") or process_image(connection.pid)
            if not path and name:
                path = _matching_service_path(name, direct)
            if not name:
                name = os.path.basename(path) if path else ""
            if not name:
                name = "System" if connection.pid == 4 else f"PID {connection.pid}"
            if path not in detail_cache:
                detail_cache[path] = file_details(path)
            details = detail_cache[path]
            if via_parent:
                parent_pid = ancestor_pid
                parent_name = ancestor_name
            else:
                parent_pid = info.get("parent") or 0
                parent_name = inventory.get(parent_pid, {}).get("name") or ""
                if direct and parent_name.lower() == "services.exe":
                    parent_pid = 0
                    parent_name = ""
            account = hosted[0]["account"] if hosted else ""
            user = process_user(connection.pid) or account
            service_command = ""
            launcher_path = ""
            if via_parent and ancestor:
                service_command = redact_secrets(ancestor[0].get("path") or "")
                launcher_path = service_executable(ancestor[0].get("path") or "")
            elif len(direct) == 1:
                service_command = redact_secrets(direct[0].get("path") or "")
            record = ProcessRecord(
                pid=connection.pid,
                name=name,
                path=path,
                user=user,
                command_line=redact_secrets(info.get("command") or ""),
                description=details["description"],
                product=details["product"],
                company=details["company"],
                started=info.get("started") or "",
                parent_pid=parent_pid,
                parent_name=parent_name,
                services=[item["display"] for item in hosted if item.get("display")],
                service_account=account,
                service_command=service_command,
                launcher_path=launcher_path,
                service_via_parent=via_parent,
            )
            by_pid[connection.pid] = record
        record.connections.append(connection)

    selected = [
        record
        for record in by_pid.values()
        if (not wanted_pids or record.pid in wanted_pids) and name_matches(record, wanted_names)
    ]
    if wanted_pids or wanted_names:
        unattributed = []

    hidden_inbound = 0
    visible: list[ProcessRecord] = []
    for record in selected:
        kept = []
        for connection in record.connections:
            if options.outbound_only and connection.direction != "outbound":
                if connection.direction == "inbound":
                    hidden_inbound += 1
                continue
            if connection.direction == "inbound" and not options.include_inbound:
                hidden_inbound += 1
                continue
            kept.append(connection)
        if not kept:
            continue
        record.connections = sorted(
            kept, key=lambda item: (item.remote_ip, item.remote_port, item.local_port, item.state)
        )
        visible.append(record)

    kept_unattributed: list[Connection] = []
    for connection in unattributed:
        if options.outbound_only and connection.direction != "outbound":
            if connection.direction == "inbound":
                hidden_inbound += 1
            continue
        if connection.direction == "inbound" and not options.include_inbound:
            hidden_inbound += 1
            continue
        kept_unattributed.append(connection)
    unattributed = sorted(
        kept_unattributed,
        key=lambda item: (item.remote_ip, item.remote_port, item.local_port, item.state),
    )

    if options.resolve_dns and (visible or unattributed):
        unique = sorted(
            {item.remote_ip for record in visible for item in record.connections}
            | {item.remote_ip for item in unattributed}
        )
        print(f"Resolving {len(unique)} public address(es)...", file=sys.stderr)
        names = resolve_names(unique, options.dns_timeout)
        for record in visible:
            for connection in record.connections:
                connection.remote_name = names.get(connection.remote_ip, "")
        for connection in unattributed:
            connection.remote_name = names.get(connection.remote_ip, "")

    for record in visible:
        record.summary, record.activity = describe_activity(record)
    visible.sort(key=lambda item: (-len(item.connections), item.name.lower(), item.pid))

    notes = [
        "Public means globally routable. Private, loopback, link-local, CGNAT "
        "(100.64.0.0/10), multicast, and documentation ranges are omitted.",
        "Outbound means this computer connected toward that address. Peer means both "
        "ports are ephemeral, so the side that opened the connection is not visible; "
        "those rows are included because the remote address is public.",
        "Activity comes from the executable description, the Windows service that "
        "started the process, the command line, and the public TCP endpoints open at "
        "collection time. Packet contents are not inspected.",
        "A process hosted by svchost can contain several services. The TCP table names "
        "the process, not the individual service inside it, when more than one is hosted.",
        "Sockets reported as PID 0 are listed as unattributed. Windows does that after "
        "the owning process has closed the connection, usually while it is in TIME_WAIT.",
        "UDP endpoints are omitted. Windows does not store a remote address for them.",
        f"The dynamic-port cutoff used to judge direction is {options.ephemeral_start}.",
    ]
    if not options.include_inbound:
        notes.append(
            f"Inbound connections from public clients are hidden ({hidden_inbound}). "
            "Pass --include-inbound to list them."
        )
    if not is_elevated():
        notes.append(
            "This prompt is not elevated. Some image paths and process command lines "
            "are blank. Service names still come from the service list and the parent "
            "process. Re-run from an elevated command prompt to fill in every command line."
        )
    if inventory_warning:
        notes.append(f"Process inventory warning: {inventory_warning}")

    return Report(
        system_name=options.system_name,
        computer=socket.gethostname(),
        collected_at=datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        elevated=is_elevated(),
        hidden_inbound=hidden_inbound,
        notes=notes,
        processes=visible,
        unattributed=unattributed,
    )


def render_text(report: Report) -> str:
    lines = [
        f"{report.system_name} — processes connected to public IP addresses",
        f"Computer: {report.computer}",
        f"Collected: {report.collected_at}",
        f"Elevation: {'administrator' if report.elevated else 'not administrator'}",
        f"Processes: {len(report.processes)}",
        f"Public TCP connections shown: {report.connection_count}",
        f"Unattributed sockets (PID 0): {len(report.unattributed)}",
        f"Inbound public connections hidden: {report.hidden_inbound}",
        "",
        "Overview",
    ]
    if not report.processes:
        lines.append("No processes currently have a TCP connection to a public IP address.")
    for record in report.processes:
        user = f", {record.user}" if record.user else ""
        connection_count = len(record.connections)
        host_count = len({item.remote_ip for item in record.connections})
        connection_word = "connection" if connection_count == 1 else "connections"
        host_word = "host" if host_count == 1 else "hosts"
        lines.append(
            f"- {record.name} (PID {record.pid}{user}): "
            f"{connection_count} {connection_word}, "
            f"{host_count} public {host_word}. "
            f"{record.summary}"
        )
    lines.append("")
    for record in report.processes:
        lines.append("-" * 78)
        user = record.user or "user unavailable"
        lines.append(f"{record.name}    PID {record.pid}    {user}")
        lines.append(f"What it is: {record.identity}")
        lines.append(f"What it is doing: {record.activity}")
        if record.services:
            lines.append("Windows service: " + "; ".join(record.services))
        if record.parent_name:
            lines.append(f"Parent: {record.parent_name} (PID {record.parent_pid})")
        if record.path:
            lines.append(f"Image: {record.path}")
        if record.launcher_path and record.launcher_path != record.path:
            lines.append(f"Service image: {record.launcher_path}")
        if record.started:
            lines.append(f"Started: {record.started}")
        if record.service_command and record.service_command != record.command_line:
            lines.append(f"Service command: {record.service_command}")
        if record.command_line:
            shown = record.command_line
            if len(shown) > 1500:
                shown = shown[:1500] + " ... [truncated in this view; full text is in CSV and JSON]"
            lines.append(f"Command: {shown}")
        lines.append("")
        for connection in record.connections:
            remote = connection.remote_endpoint
            if connection.remote_name:
                remote += f" ({connection.remote_name})"
            lines.append(
                f"  {connection.state:<12} {connection.direction:<8} "
                f"{connection.local_endpoint} -> {remote}  {connection.service}"
            )
        lines.append("")
    if report.unattributed:
        lines.append("-" * 78)
        lines.append("Unattributed sockets (PID 0)")
        lines.append(
            "Windows reported these sockets under PID 0. The process that opened them "
            "has already closed them. They are recent public destinations, not a live process."
        )
        lines.append("")
        for connection in report.unattributed:
            remote = connection.remote_endpoint
            if connection.remote_name:
                remote += f" ({connection.remote_name})"
            lines.append(
                f"  {connection.state:<12} {connection.direction:<8} "
                f"{connection.local_endpoint} -> {remote}  {connection.service}"
            )
        lines.append("")
    lines.append("-" * 78)
    lines.append("Notes")
    for note in report.notes:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    payload = {
        "system_name": report.system_name,
        "computer": report.computer,
        "collected_at": report.collected_at,
        "elevated": report.elevated,
        "process_count": len(report.processes),
        "connection_count": report.connection_count,
        "unattributed_count": len(report.unattributed),
        "inbound_public_hidden": report.hidden_inbound,
        "notes": report.notes,
        "processes": [
            {
                **{key: value for key, value in asdict(record).items() if key != "connections"},
                "public_hosts": sorted({item.remote_ip for item in record.connections}),
                "connections": [asdict(item) for item in record.connections],
            }
            for record in report.processes
        ],
        "unattributed": [asdict(item) for item in report.unattributed],
    }
    return json.dumps(payload, indent=2)


def write_csv(report: Report, path: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    fields = [
        "system_name",
        "computer",
        "collected_at",
        "pid",
        "process_name",
        "user",
        "image_path",
        "description",
        "product",
        "company",
        "started",
        "parent_pid",
        "parent_name",
        "windows_services",
        "service_account",
        "service_command",
        "command_line",
        "activity",
        "direction",
        "state",
        "local_address",
        "local_port",
        "remote_address",
        "remote_port",
        "remote_name",
        "service",
    ]
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for record in report.processes:
            for connection in record.connections:
                writer.writerow(
                    {
                        "system_name": report.system_name,
                        "computer": report.computer,
                        "collected_at": report.collected_at,
                        "pid": record.pid,
                        "process_name": record.name,
                        "user": record.user,
                        "image_path": record.path,
                        "description": record.description,
                        "product": record.product,
                        "company": record.company,
                        "started": record.started,
                        "parent_pid": record.parent_pid,
                        "parent_name": record.parent_name,
                        "windows_services": "; ".join(record.services),
                        "service_account": record.service_account,
                        "service_command": record.service_command,
                        "command_line": record.command_line,
                        "activity": record.activity,
                        "direction": connection.direction,
                        "state": connection.state,
                        "local_address": connection.local_ip,
                        "local_port": connection.local_port,
                        "remote_address": connection.remote_ip,
                        "remote_port": connection.remote_port,
                        "remote_name": connection.remote_name,
                        "service": connection.service,
                    }
                )
        for connection in report.unattributed:
            writer.writerow(
                {
                    "system_name": report.system_name,
                    "computer": report.computer,
                    "collected_at": report.collected_at,
                    "pid": 0,
                    "process_name": "unattributed (PID 0)",
                    "activity": (
                        "Windows reported PID 0. The process that opened this socket "
                        "has already closed it."
                    ),
                    "direction": connection.direction,
                    "state": connection.state,
                    "local_address": connection.local_ip,
                    "local_port": connection.local_port,
                    "remote_address": connection.remote_ip,
                    "remote_port": connection.remote_port,
                    "remote_name": connection.remote_name,
                    "service": connection.service,
                }
            )


def _state_class(state: str) -> str:
    return {
        "ESTABLISHED": "ok",
        "SYN_SENT": "wait",
        "SYN_RCVD": "wait",
        "CLOSE_WAIT": "warn",
        "CLOSING": "warn",
        "LAST_ACK": "warn",
        "FIN_WAIT1": "muted",
        "FIN_WAIT2": "muted",
        "TIME_WAIT": "muted",
    }.get(state, "muted")


def _direction_class(direction: str) -> str:
    return {"outbound": "out", "inbound": "in", "peer": "muted"}.get(direction, "muted")


def _pill(kind: str, text: str) -> str:
    return f'<span class="pill pill-{kind}">{html.escape(text)}</span>'


def _attr(name: str, value: str) -> str:
    return f' data-{name}="{html.escape(value, quote=True)}"'


def _html_connection_rows(
    connections: list[Connection],
    *,
    process: str = "",
    pid: str = "",
    user: str = "",
    winservice: str = "",
) -> str:
    rows = []
    for connection in connections:
        remote = f'<div class="mono">{html.escape(connection.remote_endpoint)}</div>'
        if connection.remote_name:
            remote += f'<div class="subtle">{html.escape(connection.remote_name)}</div>'
        address = f"{connection.local_ip} {connection.remote_ip}"
        ports = f"{connection.local_port} {connection.remote_port}"
        searchable = " ".join(
            part
            for part in (
                connection.state,
                connection.direction,
                connection.local_endpoint,
                connection.remote_endpoint,
                connection.remote_name,
                connection.service,
                address,
                ports,
                process,
                pid,
                user,
                winservice,
            )
            if part
        )
        rows.append(
            "<tr"
            + _attr("state", connection.state)
            + _attr("direction", connection.direction)
            + _attr("address", address)
            + _attr("port", ports)
            + _attr("service", connection.service)
            + _attr("host", connection.remote_name)
            + _attr("search", searchable)
            + ">"
            f"<td>{_pill(_state_class(connection.state), connection.state)}</td>"
            f"<td>{_pill(_direction_class(connection.direction), connection.direction)}</td>"
            f'<td class="mono">{html.escape(connection.local_endpoint)}</td>'
            f"<td>{remote}</td>"
            f"<td>{html.escape(connection.service)}</td>"
            "</tr>"
        )
    return "".join(rows)


def _html_table(connections: list[Connection], **context: str) -> str:
    return (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>State</th><th>Direction</th><th>Local</th><th>Remote</th><th>Service</th>"
        "</tr></thead><tbody>"
        + _html_connection_rows(connections, **context)
        + "</tbody></table></div>"
    )


def _fact(label: str, value: str) -> str:
    if not value:
        return ""
    return f"<dt>{html.escape(label)}</dt><dd>{html.escape(value)}</dd>"


def _command_block(title: str, text: str) -> str:
    if not text:
        return ""
    return (
        f"<details><summary>{html.escape(title)}</summary>"
        f"<pre>{html.escape(text)}</pre></details>"
    )


def render_html(report: Report) -> str:
    sections = []
    if not report.processes:
        sections.append(
            '<p class="empty">No processes currently have a TCP connection '
            "to a public IP address.</p>"
        )
    for record in report.processes:
        host_count = len({item.remote_ip for item in record.connections})
        connection_word = "connection" if len(record.connections) == 1 else "connections"
        host_word = "host" if host_count == 1 else "hosts"
        facts = (
            _fact("Windows service", "; ".join(record.services))
            + _fact(
                "Parent",
                f"{record.parent_name} (PID {record.parent_pid})" if record.parent_name else "",
            )
            + _fact("User", record.user)
            + _fact("Image", record.path)
            + _fact(
                "Service image",
                record.launcher_path if record.launcher_path != record.path else "",
            )
            + _fact("Started", record.started)
        )
        fact_html = f'<dl class="facts">{facts}</dl>' if facts else ""
        winservice = "; ".join(record.services)
        searchable = " ".join(
            part
            for part in (
                record.name,
                str(record.pid),
                record.user,
                record.identity,
                record.activity,
                winservice,
                record.parent_name,
                record.path,
                record.launcher_path,
                record.command_line,
                record.service_command,
            )
            if part
        )
        sections.append(
            "<section class=\"process\""
            + _attr("process", record.name)
            + _attr("pid", str(record.pid))
            + _attr("user", record.user)
            + _attr("winservice", winservice)
            + _attr("search", searchable)
            + ">"
            '<div class="proc-head">'
            f"<h2>{html.escape(record.name)} <span class=\"pid\">PID {record.pid}</span></h2>"
            f'<div class="count">{len(record.connections)} {connection_word} · {host_count} public {host_word}</div>'
            "</div>"
            f'<p class="identity">{html.escape(record.identity)}</p>'
            f'<p class="activity">{html.escape(record.activity)}</p>'
            + fact_html
            + _command_block(
                "Service command",
                record.service_command if record.service_command != record.command_line else "",
            )
            + _command_block("Command line", record.command_line)
            + _html_table(
                record.connections,
                process=record.name,
                pid=str(record.pid),
                user=record.user,
                winservice=winservice,
            )
            + "</section>"
        )
    unattributed_html = ""
    if report.unattributed:
        unattributed_html = (
            '<section class="process"'
            + _attr("process", "unattributed")
            + _attr("pid", "0")
            + _attr("user", "")
            + _attr("winservice", "")
            + _attr("search", "unattributed PID 0")
            + ">"
            "<h2>Unattributed sockets</h2>"
            '<p class="activity">Windows reported these sockets under PID 0. The process that '
            "opened them has already closed them. They are recent public destinations, not a live process.</p>"
            + _html_table(report.unattributed, process="unattributed", pid="0")
            + "</section>"
        )
    notes = "".join(f"<li>{html.escape(note)}</li>" for note in report.notes)
    elevation = "Administrator" if report.elevated else "Not elevated"
    search_script = """<script>
(function () {
  var query = document.getElementById("q");
  var field = document.getElementById("field");
  var status = document.getElementById("find-count");
  var empty = document.getElementById("no-matches");
  var rowFields = {state:1, direction:1, address:1, port:1, service:1, host:1};

  function norm(value) {
    return (value || "").toLowerCase().replace(/[_-]+/g, " ").replace(/\\s+/g, " ").trim();
  }

  function hits(hay, q) {
    var words = norm(q).split(" ").filter(Boolean);
    var text = norm(hay);
    return words.every(function (word) { return text.indexOf(word) !== -1; });
  }

  function apply() {
    var q = query.value;
    var chosen = field.value;
    var sections = document.querySelectorAll("section.process");
    var processes = 0;
    var connections = 0;
    var searching = norm(q).length > 0;
    sections.forEach(function (section) {
      var rows = section.querySelectorAll("tbody tr");
      var processHit = hits(section.getAttribute("data-" + chosen) || "", q);
      var allHit = hits(section.getAttribute("data-search") || "", q);
      if (!searching) {
        rows.forEach(function (row) { row.hidden = false; });
        section.hidden = false;
        processes += 1;
        connections += rows.length;
        return;
      }
      if (rowFields[chosen]) {
        var any = false;
        rows.forEach(function (row) {
          var ok = hits(row.getAttribute("data-" + chosen) || "", q);
          row.hidden = !ok;
          if (ok) { any = true; connections += 1; }
        });
        section.hidden = !any;
        if (any) processes += 1;
        return;
      }
      if (chosen === "all" && !allHit) {
        var matched = false;
        rows.forEach(function (row) {
          var ok = hits(row.getAttribute("data-search") || "", q);
          row.hidden = !ok;
          if (ok) { matched = true; connections += 1; }
        });
        section.hidden = !matched;
        if (matched) processes += 1;
        return;
      }
      var show = chosen === "all" ? allHit : processHit;
      rows.forEach(function (row) { row.hidden = false; });
      section.hidden = !show;
      if (show) { processes += 1; connections += rows.length; }
    });
    status.hidden = !searching;
    status.textContent = searching
      ? connections + (connections === 1 ? " connection" : " connections")
        + " in " + processes + (processes === 1 ? " process" : " processes")
      : "";
    empty.hidden = !searching || processes > 0;
  }

  query.addEventListener("input", apply);
  field.addEventListener("change", apply);
})();
</script>"""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(report.system_name)} public connections</title>
<style>
:root {{
  --ink: #152033;
  --muted: #5d6b82;
  --line: #e6ebf2;
  --accent: #1d4ed8;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: #fff;
  color: var(--ink);
  font-family: "Segoe UI Variable Text", "Segoe UI", sans-serif;
  line-height: 1.5;
}}
.wrap {{ max-width: 980px; margin: 0 auto; padding: 40px 28px 80px; }}
.hero {{ padding-bottom: 8px; }}
.eyebrow {{
  margin: 0 0 6px;
  color: var(--accent);
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}}
h1 {{
  margin: 0;
  font-size: 1.85rem;
  font-weight: 650;
  letter-spacing: -0.03em;
  line-height: 1.15;
}}
.lede {{ margin: 8px 0 0; color: var(--muted); }}
.meta {{
  margin: 14px 0 0;
  color: var(--muted);
  font-size: 0.92rem;
}}
.meta strong {{ color: var(--ink); font-weight: 650; }}
h2 {{ margin: 0; font-size: 1.12rem; letter-spacing: -0.02em; }}
.process {{
  padding: 28px 0 8px;
  border-top: 1px solid var(--line);
}}
.empty {{ color: var(--muted); }}
.proc-head {{
  display: flex;
  justify-content: space-between;
  gap: 16px;
  align-items: baseline;
}}
.pid {{ color: var(--muted); font-weight: 550; font-size: 0.92rem; }}
.count {{ color: var(--muted); font-size: 0.85rem; white-space: nowrap; }}
.identity {{ margin: 8px 0 0; font-weight: 650; }}
.activity {{ margin: 6px 0 0; color: #334155; }}
.facts {{
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  column-gap: 18px;
  row-gap: 8px;
  align-items: baseline;
  margin: 14px 0 4px;
  font-size: 0.9rem;
}}
.facts dt {{ color: var(--muted); }}
.facts dd {{ margin: 0; overflow-wrap: anywhere; }}
.table-wrap {{ overflow-x: auto; margin: 8px -6px 12px; }}
table {{ width: 100%; border-collapse: collapse; }}
th {{
  text-align: left;
  font-size: 0.72rem;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--muted);
  font-weight: 650;
  padding: 10px 12px;
  border-bottom: 1px solid var(--line);
}}
td {{
  padding: 11px 12px;
  border-bottom: 1px solid var(--line);
  vertical-align: top;
  font-size: 0.92rem;
}}
tr:last-child td {{ border-bottom: 0; }}
.num {{ font-variant-numeric: tabular-nums; color: var(--muted); }}
.mono {{
  font-family: "Cascadia Mono", Consolas, ui-monospace, monospace;
  font-size: 0.8rem;
}}
.subtle {{ color: var(--muted); font-size: 0.8rem; margin-top: 2px; }}
.pill {{
  display: inline-block;
  border-radius: 999px;
  padding: 2px 8px;
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.02em;
  white-space: nowrap;
}}
.pill-ok {{ background: #e5f6ec; color: #087443; }}
.pill-wait {{ background: #fff6db; color: #946200; }}
.pill-warn {{ background: #ffeceb; color: #b42318; }}
.pill-muted {{ background: #eef2f6; color: #526277; }}
.pill-out {{ background: #e8f0ff; color: #1d4ed8; }}
.pill-in {{ background: #f3e8ff; color: #6d28d9; }}
details {{ margin: 8px 0 4px; }}
summary {{
  cursor: pointer;
  color: var(--accent);
  font-size: 0.88rem;
  font-weight: 650;
}}
pre {{
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  margin: 8px 0 0;
  padding: 0 0 0 12px;
  border-left: 2px solid var(--line);
  font-family: "Cascadia Mono", Consolas, ui-monospace, monospace;
  font-size: 0.78rem;
  line-height: 1.45;
  color: #243044;
}}
.find {{
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 10px 14px;
  margin-top: 18px;
}}
.find input {{
  flex: 1 1 220px;
  min-width: 0;
  font: inherit;
  color: var(--ink);
  background: transparent;
  border: 0;
  border-bottom: 1px solid var(--line);
  border-radius: 0;
  padding: 8px 0;
  outline: none;
}}
.find input:focus {{ border-bottom-color: var(--accent); }}
.criterion {{
  color: var(--muted);
  font-size: 0.92rem;
}}
.criterion select {{
  font: inherit;
  color: var(--ink);
  background: transparent;
  border: 0;
  border-bottom: 1px solid var(--line);
  border-radius: 0;
  padding: 8px 2px;
  margin-left: 6px;
  cursor: pointer;
  outline: none;
}}
.criterion select:focus {{ border-bottom-color: var(--accent); }}
.find-count {{ margin: 8px 0 0; color: var(--muted); font-size: 0.85rem; }}
.notes {{
  padding-top: 28px;
  border-top: 1px solid var(--line);
  color: var(--muted);
}}
.notes h2 {{ margin-bottom: 8px; color: var(--ink); }}
.notes ul {{ margin: 0; padding-left: 18px; }}
.notes li + li {{ margin-top: 6px; }}
@media (max-width: 800px) {{
  .wrap {{ padding: 28px 18px 64px; }}
  .proc-head {{ flex-direction: column; align-items: flex-start; gap: 4px; }}
  h1 {{ font-size: 1.55rem; }}
}}
@media (max-width: 560px) {{
  .facts {{ grid-template-columns: 1fr; }}
}}
</style>
</head>
<body>
<div class="wrap">
<header class="hero">
<p class="eyebrow">Public connections</p>
<h1>{html.escape(report.system_name)}</h1>
<p class="lede">Processes on this computer with a TCP connection to a public IP address, and what each one is doing.</p>
<p class="meta">
<strong>{html.escape(report.computer)}</strong>
 · {html.escape(report.collected_at)}
 · {elevation}
 · {len(report.processes)} processes
 · {report.connection_count} public connections
 · {len(report.unattributed)} unattributed
 · {report.hidden_inbound} inbound hidden
</p>
<form class="find" role="search">
<input id="q" type="search" placeholder="Search" aria-label="Search" autocomplete="off" spellcheck="false">
<label class="criterion">in
<select id="field" aria-label="Search criteria">
<option value="all">all fields</option>
<option value="process">process</option>
<option value="pid">PID</option>
<option value="user">user</option>
<option value="winservice">Windows service</option>
<option value="state">state</option>
<option value="direction">direction</option>
<option value="address">IP address</option>
<option value="port">port</option>
<option value="service">port service</option>
<option value="host">remote name</option>
</select>
</label>
</form>
<p class="find-count" id="find-count" hidden></p>
<p class="empty" id="no-matches" hidden>Nothing matches that search.</p>
</header>
{"".join(sections)}
{unattributed_html}
<section class="notes">
<h2>Notes</h2>
<ul>{notes}</ul>
</section>
</div>
{search_script}
</body>
</html>
"""


def write_html(report: Report, path: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(render_html(report))


def self_test() -> int:
    checks = {
        "8.8.8.8": True,
        "1.1.1.1": True,
        "172.32.1.1": True,
        "2001:4860:4860::8888": True,
        "::ffff:8.8.8.8": True,
        "10.1.2.3": False,
        "192.168.0.1": False,
        "172.16.5.5": False,
        "172.31.255.255": False,
        "127.0.0.1": False,
        "169.254.1.1": False,
        "100.64.0.1": False,
        "100.127.255.255": False,
        "0.0.0.0": False,
        "255.255.255.255": False,
        "224.0.0.1": False,
        "240.0.0.1": False,
        "192.0.2.1": False,
        "198.51.100.1": False,
        "203.0.113.1": False,
        "::1": False,
        "fe80::1": False,
        "fc00::1": False,
        "fd12::1": False,
        "::ffff:10.0.0.1": False,
        "": False,
        "not-an-ip": False,
    }
    failed = False
    for address, expected in checks.items():
        actual = is_public_address(address)
        if actual != expected:
            print(f"FAIL public {address!r}: expected {expected}, got {actual}")
            failed = True
    directions = [
        (54321, 443, "ESTABLISHED", "outbound"),
        (443, 54321, "ESTABLISHED", "inbound"),
        (50000, 50001, "ESTABLISHED", "peer"),
        (12345, 443, "SYN_SENT", "outbound"),
        (443, 12345, "SYN_RCVD", "inbound"),
        (8080, 443, "ESTABLISHED", "outbound"),
        (443, 8080, "ESTABLISHED", "inbound"),
    ]
    for local_port, remote_port, state, expected in directions:
        actual = classify_direction(local_port, remote_port, state, 49152)
        if actual != expected:
            print(
                f"FAIL direction {local_port}->{remote_port} {state}: "
                f"expected {expected}, got {actual}"
            )
            failed = True
    redacted = redact_secrets('java -Ddb.password=supersecret --token abcdef -jar app.jar')
    if "supersecret" in redacted or "abcdef" in redacted or "***" not in redacted:
        print(f"FAIL redact: {redacted}")
        failed = True
    if struct.calcsize("<IIIIII") != 24 or struct.calcsize("<16sII16sIIII") != 56:
        print("FAIL tcp row sizes")
        failed = True
    quoted = r'"C:\Program Files\ManageEngine\OpManagerProbe\bin\wrapper.exe" -s wrapper.conf'
    if service_executable(quoted) != r"C:\Program Files\ManageEngine\OpManagerProbe\bin\wrapper.exe":
        print(f"FAIL service executable quoted: {service_executable(quoted)!r}")
        failed = True
    plain = r"C:\WINDOWS\system32\svchost.exe -k netsvcs -p"
    if service_executable(plain) != r"C:\WINDOWS\system32\svchost.exe":
        print(f"FAIL service executable plain: {service_executable(plain)!r}")
        failed = True
    if failed:
        print("self-test failed")
        return 1
    print("self-test passed")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "List processes on this Windows computer that have TCP connections "
            "to public IP addresses, and describe what each process is doing."
        )
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--system-name",
        default="WSS Monitoring Server",
        help="Name printed in the report header (default: %(default)s)",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON instead of the text report")
    parser.add_argument("--csv", metavar="FILE", help="Write one row per connection")
    parser.add_argument("--html", metavar="FILE", help="Write an HTML report")
    parser.add_argument(
        "--no-dns",
        action="store_true",
        help="Do not look up names for remote addresses",
    )
    parser.add_argument(
        "--dns-timeout",
        type=float,
        default=12.0,
        help="Seconds to spend on reverse lookups (default: %(default)s)",
    )
    parser.add_argument(
        "--include-inbound",
        action="store_true",
        help="Also list public clients that connected to this computer",
    )
    parser.add_argument(
        "--outbound-only",
        action="store_true",
        help="Hide peer connections whose direction is ambiguous",
    )
    parser.add_argument(
        "--process",
        action="append",
        default=[],
        help="Only this process name (repeatable, or comma-separated). Substring match.",
    )
    parser.add_argument("--pid", action="append", type=int, default=[], help="Only this PID (repeatable)")
    parser.add_argument(
        "--ephemeral-start",
        type=int,
        default=49152,
        help="First dynamic TCP port, used to tell outbound from inbound (default: %(default)s)",
    )
    parser.add_argument(
        "--watch",
        type=float,
        metavar="SECONDS",
        help="Reprint the report on this interval until Ctrl+C",
    )
    parser.add_argument("--self-test", action="store_true", help="Check address and direction rules")
    return parser


def emit(report: Report, options: argparse.Namespace) -> None:
    if options.json:
        print(render_json(report))
    else:
        text = render_text(report)
        print(text, end="" if text.endswith("\n") else "\n")
    if options.csv:
        write_csv(report, options.csv)
        print(f"Wrote {os.path.abspath(options.csv)}", file=sys.stderr)
    if options.html:
        write_html(report, options.html)
        print(f"Wrote {os.path.abspath(options.html)}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    if sys.platform != "win32":
        print("This tool reads the Windows TCP connection table. Run it on the WSS Monitoring Server.", file=sys.stderr)
        return 2
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    options = build_parser().parse_args(argv)
    options.resolve_dns = not options.no_dns
    if options.self_test:
        return self_test()
    if options.watch is not None and options.watch <= 0:
        print("--watch interval must be greater than zero", file=sys.stderr)
        return 2
    try:
        while True:
            report = collect(options)
            if options.watch and not options.json:
                os.system("cls")
            emit(report, options)
            if not options.watch:
                return 0
            time.sleep(options.watch)
    except KeyboardInterrupt:
        print("", file=sys.stderr)
        return 0
    except OSError as exc:
        print(f"Could not read TCP connections: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
