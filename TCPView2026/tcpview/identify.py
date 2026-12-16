"""Say whether a socket belongs to an application, a service, or Windows itself."""

from __future__ import annotations

import ntpath
import re
from dataclasses import dataclass

from tcpview.model import ProcessInfo

APPLICATION = "application"
SERVICE = "service"
WINDOWS = "windows"
UNIDENTIFIED = "unidentified"

KIND_ORDER = (APPLICATION, SERVICE, WINDOWS, UNIDENTIFIED)

KIND_LABELS = {
    APPLICATION: "Application",
    SERVICE: "Background service",
    WINDOWS: "Windows component",
    UNIDENTIFIED: "Unidentified",
}

KIND_PLURALS = {
    APPLICATION: "Applications",
    SERVICE: "Background services",
    WINDOWS: "Windows components",
    UNIDENTIFIED: "Unidentified",
}

KIND_HINTS = {
    APPLICATION: "Programs started by a signed-in user",
    SERVICE: "Third-party programs running without a user, usually as a Windows service",
    WINDOWS: "Windows itself and Microsoft services",
    UNIDENTIFIED: "Details hidden without elevation",
}

_WINDOWS_DIR = re.compile(r"^[a-z]:\\windows\\", re.IGNORECASE)
_SYSTEM_ACCOUNT_PREFIXES = (
    "nt authority\\",
    "nt service\\",
    "window manager\\",
    "font driver host\\",
)
_SYSTEM_ACCOUNT_NAMES = {"system", "localsystem", "local service", "network service"}

# Programs that run other people's code. Two node.exe processes are rarely the
# same application, so each one is named after what it runs and kept separate.
_RUNTIMES = {
    "node": "Node.js",
    "python": "Python",
    "pythonw": "Python",
    "py": "Python",
    "java": "Java",
    "javaw": "Java",
    "dotnet": ".NET",
    "pwsh": "PowerShell",
    "powershell": "PowerShell",
    "ruby": "Ruby",
    "php": "PHP",
    "deno": "Deno",
    "bun": "Bun",
    "perl": "Perl",
}
_SCRIPT_EXTENSIONS = (
    ".js", ".mjs", ".cjs", ".ts", ".py", ".pyw", ".jar", ".ps1", ".rb", ".php", ".dll", ".pl",
)
_TOKEN = re.compile(r'"[^"]*"|\S+')


@dataclass(frozen=True)
class Identity:
    kind: str
    name: str
    subtitle: str
    publisher: str
    reason: str
    key: tuple

    @property
    def label(self) -> str:
        return KIND_LABELS[self.kind]


def is_system_account(account: str) -> bool:
    text = (account or "").strip().lower()
    if not text:
        return False
    return text in _SYSTEM_ACCOUNT_NAMES or text.startswith(_SYSTEM_ACCOUNT_PREFIXES)


def _service_names(proc: ProcessInfo) -> list[str]:
    names: list[str] = []
    for svc in proc.service_infos:
        label = svc.display or svc.name
        if label and label not in names:
            names.append(label)
    return names


def _generic_product(product: str) -> bool:
    text = (product or "").lower()
    return "windows" in text and "operating system" in text


def _stem(name: str) -> str:
    stem = ntpath.splitext(name or "")[0]
    return stem or name


def _runtime_label(proc: ProcessInfo) -> str:
    stem = _stem(proc.name or ntpath.basename(proc.exe or "")).lower()
    return _RUNTIMES.get(stem, "")


def _runtime_target(cmdline: str) -> str:
    """The script or jar a runtime was started with, as folder\\file."""
    tokens = [token.strip('"') for token in _TOKEN.findall(cmdline or "")][1:]
    target = next((t for t in tokens if t.lower().endswith(_SCRIPT_EXTENSIONS)), "")
    if not target:
        target = next((t for t in tokens if not t.startswith(("-", "/"))), "")
    if not target:
        return ""
    parts = [part for part in re.split(r"[\\/]", target) if part]
    return "\\".join(parts[-2:])


def _runtime_identity(proc: ProcessInfo, label: str) -> tuple[str, tuple]:
    target = _runtime_target(proc.cmdline)
    name = f"{label}: {target}" if target else f"{label} (PID {proc.pid})"
    return name, ("pid", proc.pid)


def _name_list(names: list[str], limit: int = 3) -> str:
    shown = names[:limit]
    text = ", ".join(shown)
    if len(names) > limit:
        text += f" +{len(names) - limit} more"
    return text


def identify(proc: ProcessInfo) -> Identity:
    exe = (proc.exe or "").replace("/", "\\")
    exe_key = exe.lower()
    in_windows = bool(_WINDOWS_DIR.match(exe))
    microsoft = "microsoft" in (proc.company or "").lower()
    services = _service_names(proc)
    system_account = is_system_account(proc.username) or any(
        is_system_account(svc.account) for svc in proc.service_infos
    )
    exe_name = proc.name or ntpath.basename(exe)

    if proc.pid == 0 or (proc.name or "").lower() == "system idle process":
        return Identity(
            kind=UNIDENTIFIED,
            name="(no owning process)",
            subtitle="",
            publisher="",
            reason=(
                "Windows reports PID 0 for sockets whose process has already closed them, "
                "usually while the connection waits in TIME_WAIT."
            ),
            key=("pid", 0),
        )

    if proc.pid == 4 or (proc.name or "").lower() == "system":
        return Identity(
            kind=WINDOWS,
            name="Windows kernel (System)",
            subtitle="System",
            publisher="Microsoft Corporation",
            reason=(
                "The Windows kernel. It owns sockets on behalf of drivers such as "
                "file sharing (SMB) and HTTP.sys."
            ),
            key=("pid", proc.pid),
        )

    if services:
        via = f" It was started by {proc.service_via}." if proc.service_via else ""
        accounts = sorted({svc.account for svc in proc.service_infos if svc.account})
        account = f", running as {', '.join(accounts)}" if accounts else ""
        names = _name_list(services)
        if in_windows or microsoft:
            kind = WINDOWS
            reason = f"Microsoft's Windows service {names}{account}.{via}"
        else:
            kind = SERVICE
            reason = f"Registered Windows service {names}{account}, not tied to a signed-in user.{via}"
        if len(services) > 1 and kind == WINDOWS:
            reason += " A shared service host runs several services in one process."
        return Identity(
            kind=kind,
            name=names,
            subtitle=exe_name,
            publisher="" if kind == SERVICE else proc.company,
            reason=reason,
            key=("service", tuple(sorted(services))),
        )

    if in_windows:
        name = proc.description or _stem(exe_name) or proc.label
        who = f" as {proc.username}" if proc.username else ""
        return Identity(
            kind=WINDOWS,
            name=name,
            subtitle=exe_name,
            publisher=proc.company,
            reason=f"Installed under the Windows folder and run{who}. It ships with Windows.",
            key=("exe", exe_key),
        )

    if not exe and not proc.username and not proc.description:
        return Identity(
            kind=UNIDENTIFIED,
            name=proc.label,
            subtitle="",
            publisher="",
            reason=proc.access_note or "Windows did not give this program's name, path, or owner.",
            key=("pid", proc.pid),
        )

    product = "" if _generic_product(proc.product) else proc.product
    name = product or proc.description or _stem(exe_name) or proc.label
    key = ("exe", exe_key or (proc.name or "").lower(), name)
    runtime = _runtime_label(proc)
    if runtime:
        name, key = _runtime_identity(proc, runtime)
    if system_account:
        return Identity(
            kind=SERVICE,
            name=name,
            subtitle=exe_name,
            publisher=proc.company,
            reason=(
                f"Runs as {proc.username or 'a system account'} with no signed-in user, "
                "but is not registered as a Windows service itself."
                + (f" It was started by {proc.parent_name}." if proc.parent_name else "")
            ),
            key=key,
        )
    who = f" as {proc.username}" if proc.username else ""
    return Identity(
        kind=APPLICATION,
        name=name,
        subtitle=exe_name,
        publisher=proc.company,
        reason=f"A program started by a signed-in user{who}. It is not a Windows service.",
        key=key,
    )
