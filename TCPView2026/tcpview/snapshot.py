"""Read the live connection table and describe each owning process."""

from __future__ import annotations

import ctypes
import json
import os
import socket
import subprocess
import threading
import time
from ctypes import wintypes
from dataclasses import replace

import psutil

from tcpview.classify import direction, is_public_ip, port_use
from tcpview.identify import is_system_account
from tcpview.model import Connection, ProcessInfo, ServiceInfo, Snapshot

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_POWERSHELL = (
    os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "System32",
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
    )
    if os.name == "nt"
    else "powershell"
)
_SERVICE_SCRIPT = r"""
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
Get-CimInstance -ClassName Win32_Service |
  Select-Object Name, ProcessId, DisplayName, Description, State, StartName |
  ConvertTo-Json -Compress -Depth 3
"""


def current_user() -> str:
    domain = os.environ.get("USERDOMAIN", "")
    name = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    if domain and name:
        return f"{domain}\\{name}"
    return name


def is_elevated() -> bool:
    if os.name != "nt":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _join_cmdline(args: list[str] | None) -> str:
    if not args:
        return ""
    parts: list[str] = []
    for arg in args:
        if arg is None:
            continue
        if arg == "" or any(ch in arg for ch in ' \t"'):
            parts.append('"' + arg.replace('"', '\\"') + '"')
        else:
            parts.append(arg)
    text = " ".join(parts)
    if len(text) > 4000:
        return text[:4000] + " ..."
    return text


def _file_strings(path: str) -> dict[str, str]:
    """Read FileDescription / CompanyName from a Windows version resource."""
    if os.name != "nt" or not path or not os.path.isfile(path):
        return {}
    try:
        version = ctypes.WinDLL("version")
    except OSError:
        return {}
    version.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    version.GetFileVersionInfoSizeW.restype = wintypes.DWORD
    version.GetFileVersionInfoW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
    ]
    version.GetFileVersionInfoW.restype = wintypes.BOOL
    version.VerQueryValueW.argtypes = [
        wintypes.LPCVOID,
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.UINT),
    ]
    version.VerQueryValueW.restype = wintypes.BOOL

    size = version.GetFileVersionInfoSizeW(path, None)
    if not size:
        return {}
    buffer = ctypes.create_string_buffer(size)
    if not version.GetFileVersionInfoW(path, 0, size, buffer):
        return {}

    class LangCodePage(ctypes.Structure):
        _fields_ = [("lang", wintypes.WORD), ("cp", wintypes.WORD)]

    pointer = ctypes.c_void_p()
    length = wintypes.UINT()
    if not version.VerQueryValueW(
        buffer, "\\VarFileInfo\\Translation", ctypes.byref(pointer), ctypes.byref(length)
    ):
        return {}
    if not pointer.value or length.value < 4:
        return {}
    count = length.value // ctypes.sizeof(LangCodePage)
    rows = ctypes.cast(pointer, ctypes.POINTER(LangCodePage * count)).contents
    # Prefer US English when the binary ships more than one translation.
    order = sorted(range(count), key=lambda i: 0 if rows[i].lang == 0x0409 else 1)
    keys = ("FileDescription", "CompanyName", "ProductName", "FileVersion")
    found: dict[str, str] = {}
    for index in order:
        lang = rows[index].lang
        codepage = rows[index].cp
        for key in keys:
            if found.get(key):
                continue
            block = f"\\StringFileInfo\\{lang:04X}{codepage:04X}\\{key}"
            value_ptr = ctypes.c_void_p()
            value_len = wintypes.UINT()
            if not version.VerQueryValueW(buffer, block, ctypes.byref(value_ptr), ctypes.byref(value_len)):
                continue
            if not value_ptr.value or not value_len.value:
                continue
            text = ctypes.wstring_at(value_ptr.value).replace("\x00", "").strip()
            if text:
                found[key] = text
        if all(found.get(key) for key in keys[:2]):
            break
    return found


def load_services(timeout: float = 25.0) -> tuple[dict[int, list[ServiceInfo]], str]:
    """Map a running service's PID to its display name and description."""
    if os.name != "nt" or not os.path.isfile(_POWERSHELL):
        return {}, ""
    try:
        completed = subprocess.run(
            [_POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", _SERVICE_SCRIPT],
            capture_output=True,
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {}, f"Windows service list was not available ({exc})."
    raw = completed.stdout or b""
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        text = raw.decode("utf-16", errors="replace")
    else:
        text = raw.decode("utf-8", errors="replace")
    text = text.strip()
    if not text:
        detail = (completed.stderr or b"").decode("utf-8", errors="replace").strip()
        if detail:
            return {}, "Windows service list was not available."
        return {}, ""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return {}, "Windows service list could not be read."
    if isinstance(payload, dict):
        payload = [payload]
    mapping: dict[int, list[ServiceInfo]] = {}
    for item in payload:
        if not isinstance(item, dict):
            continue
        try:
            pid = int(item.get("ProcessId") or 0)
        except (TypeError, ValueError):
            continue
        if pid <= 0:
            continue
        mapping.setdefault(pid, []).append(
            ServiceInfo(
                name=str(item.get("Name") or ""),
                display=str(item.get("DisplayName") or item.get("Name") or ""),
                description=str(item.get("Description") or ""),
                account=str(item.get("StartName") or ""),
                state=str(item.get("State") or ""),
            )
        )
    return mapping, ""


class Inspector:
    """Cache process metadata across refreshes. Services load on a side thread."""

    def __init__(self) -> None:
        self._proc_cache: dict[tuple[int, float], ProcessInfo] = {}
        self._file_cache: dict[str, dict[str, str]] = {}
        self._parent_names: dict[int, str] = {}
        self._services: dict[int, list[ServiceInfo]] = {}
        self._service_note = ""
        self._service_gen = 0
        self._lock = threading.Lock()
        self._started = False

    def start_service_loader(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True
        threading.Thread(target=self._service_loop, name="services", daemon=True).start()

    def _service_loop(self) -> None:
        while True:
            mapping, note = load_services()
            with self._lock:
                self._services = mapping
                self._service_note = note
                self._service_gen += 1
            threading.Event().wait(60)

    def service_snapshot(self) -> tuple[dict[int, list[ServiceInfo]], str, int]:
        with self._lock:
            return dict(self._services), self._service_note, self._service_gen

    def capture(self, *, wait_for_services: bool = False) -> Snapshot:
        if wait_for_services and not self._services and not self._service_note:
            mapping, note = load_services()
            with self._lock:
                self._services = mapping
                self._service_note = note
                self._service_gen += 1
        services, service_note, _gen = self.service_snapshot()
        connections, error = self._connections(services)
        return Snapshot(
            captured_at=time.time(),
            host=socket.gethostname(),
            elevated=is_elevated(),
            user=current_user(),
            connections=connections,
            service_note=service_note,
            error=error,
        )

    def _connections(
        self, services: dict[int, list[ServiceInfo]]
    ) -> tuple[list[Connection], str]:
        try:
            raw = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            return [], "Access denied while reading the connection table. Re-run as Administrator."
        except Exception as exc:
            return [], f"Could not read the connection table ({exc})."

        live_pids = {item.pid for item in raw if isinstance(item.pid, int)}
        self._proc_cache = {
            key: value for key, value in self._proc_cache.items() if key[0] in live_pids
        }
        processes: dict[int, ProcessInfo] = {}
        for pid in live_pids:
            processes[pid] = self._describe(pid, services)

        connections: list[Connection] = []
        for item in raw:
            local_ip, local_port = _addr(item.laddr)
            remote_ip, remote_port = _addr(item.raddr)
            proto = "UDP" if item.type == socket.SOCK_DGRAM else "TCP"
            if proto == "UDP":
                state = "OPEN" if remote_ip else "LISTEN"
            else:
                state = item.status or ""
            tcp_state = state if proto == "TCP" else ("LISTEN" if not remote_ip else "")
            way = direction(local_port, remote_port, tcp_state)
            pid = item.pid
            process = processes.get(pid) if isinstance(pid, int) else _unowned()
            connections.append(
                Connection(
                    proto=proto,
                    pid=pid,
                    local_ip=local_ip,
                    local_port=local_port,
                    remote_ip=remote_ip,
                    remote_port=remote_port,
                    state=state,
                    public=is_public_ip(remote_ip) if remote_ip else False,
                    direction=way,
                    port_use=port_use(way, local_port, remote_port),
                    process=process,
                )
            )
        return connections, ""

    def _describe(self, pid: int, services: dict[int, list[ServiceInfo]]) -> ProcessInfo:
        own = services.get(pid, [])
        try:
            proc = psutil.Process(pid)
            created = float(proc.create_time())
        except psutil.NoSuchProcess:
            return replace(_missing(pid), service_infos=list(own))
        except psutil.AccessDenied:
            return replace(_denied(pid), service_infos=list(own))
        except Exception:
            return replace(ProcessInfo(pid=pid, name=f"PID {pid}"), service_infos=list(own))

        cached = self._proc_cache.get((pid, created))
        if cached is None:
            cached = self._read_process(proc, pid, created)
            self._proc_cache[(pid, created)] = cached
        if own:
            return replace(cached, service_infos=list(own))
        inherited, via = _inherited_service(cached, services)
        return replace(cached, service_infos=inherited, service_via=via)

    def _read_process(self, proc: psutil.Process, pid: int, created: float) -> ProcessInfo:
        name = _call(proc.name, "")
        exe = _call(proc.exe, "")
        cmdline = _join_cmdline(_call(proc.cmdline, None))
        username = _call(proc.username, "")
        ppid = _call(proc.ppid, None)
        notes: list[str] = []
        if not exe and not cmdline:
            notes.append("Path and command line are unavailable without elevation.")
        elif not cmdline:
            notes.append("Command line is unavailable without elevation.")
        info = ProcessInfo(
            pid=pid,
            name=str(name or ""),
            exe=str(exe or ""),
            cmdline=cmdline,
            username=str(username or ""),
            create_time=created,
            ppid=int(ppid) if isinstance(ppid, int) else None,
            parent_name=self._parent_name(ppid) if isinstance(ppid, int) else "",
            access_note=" ".join(notes),
            lineage=self._lineage(proc),
        )
        strings = self._file_info(info.exe)
        info.description = strings.get("FileDescription", "")
        info.company = strings.get("CompanyName", "")
        info.product = strings.get("ProductName", "")
        info.file_version = strings.get("FileVersion", "")
        if not info.name and info.description:
            info.name = info.description
        return info

    def _lineage(self, proc: psutil.Process, depth: int = 5) -> list[tuple[int, str]]:
        chain: list[tuple[int, str]] = []
        current = proc
        for _ in range(depth):
            try:
                parent = current.parent()
            except (psutil.Error, OSError):
                break
            if parent is None:
                break
            name = self._parent_names.get(parent.pid)
            if name is None:
                try:
                    name = parent.name() or ""
                except (psutil.Error, OSError):
                    name = ""
                self._parent_names[parent.pid] = name
            chain.append((parent.pid, name))
            current = parent
        return chain

    def _parent_name(self, pid: int) -> str:
        cached = self._parent_names.get(pid)
        if cached is not None:
            return cached
        try:
            name = psutil.Process(pid).name() or ""
        except (psutil.Error, OSError):
            name = ""
        self._parent_names[pid] = name
        return name

    def _file_info(self, path: str) -> dict[str, str]:
        if not path:
            return {}
        key = os.path.normcase(path)
        cached = self._file_cache.get(key)
        if cached is None:
            try:
                cached = _file_strings(path)
            except Exception:
                cached = {}
            self._file_cache[key] = cached
        return cached


def _inherited_service(
    info: ProcessInfo, services: dict[int, list[ServiceInfo]]
) -> tuple[list[ServiceInfo], str]:
    """A helper such as java.exe belongs to the service that launched it.

    Only processes that run without a signed-in user inherit a service. A
    program a user opened from a shared svchost host stays an application.
    """
    if info.username and not is_system_account(info.username):
        return [], ""
    for pid, name in info.lineage:
        found = services.get(pid)
        if not found:
            continue
        if not info.username and name.lower() == "svchost.exe":
            return [], ""
        return list(found), f"{name or 'service host'} (PID {pid})"
    return [], ""


def _addr(value: object) -> tuple[str, int]:
    if not value:
        return "", 0
    ip = getattr(value, "ip", "") or ""
    port = int(getattr(value, "port", 0) or 0)
    return ip, port


def _call(func, default):
    try:
        return func()
    except (psutil.Error, OSError, PermissionError):
        return default


def _unowned() -> ProcessInfo:
    return ProcessInfo(
        pid=-1,
        name="(no owning process)",
        access_note="Windows did not report an owning process for this socket.",
    )


def _missing(pid: int) -> ProcessInfo:
    return ProcessInfo(pid=pid, name="(exited)", access_note="The process exited during capture.")


def _denied(pid: int) -> ProcessInfo:
    return ProcessInfo(
        pid=pid,
        name=f"PID {pid}",
        access_note="Process details are unavailable without elevation.",
    )
