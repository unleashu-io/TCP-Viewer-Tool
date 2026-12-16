"""Turn a snapshot into the ticket report, CSV, JSON, and HTML."""

from __future__ import annotations

import csv
import html
import io
import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from tcpview.classify import is_active, service_name
from tcpview.identify import (
    APPLICATION,
    KIND_HINTS,
    KIND_LABELS,
    KIND_ORDER,
    KIND_PLURALS,
    SERVICE,
    UNIDENTIFIED,
    WINDOWS,
    Identity,
    identify,
)
from tcpview.model import Connection, ProcessInfo, Snapshot


@dataclass
class ViewFilter:
    """What the window (or a one-shot report) is currently showing."""

    mode: str = "outbound_public"
    active_only: bool = True
    query: str = ""
    field: str = "all"


SEARCH_FIELDS = (
    ("all", "all fields"),
    ("application", "application name"),
    ("kind", "type (application, service, Windows)"),
    ("process", "process"),
    ("pid", "PID"),
    ("user", "user"),
    ("winservice", "Windows service"),
    ("state", "state"),
    ("direction", "direction"),
    ("address", "IP address"),
    ("port", "port"),
    ("service", "port service"),
    ("host", "remote name"),
)


MODE_LABELS = {
    "outbound_public": "Active outbound connections to public IP addresses",
    "inbound_public": "Active inbound connections from public IP addresses",
    "any_public": "Connections whose remote address is a public IP",
    "all": "All captured connections",
}


def _clean(text: str) -> str:
    return " ".join((text or "").split())


def _sentence(text: str) -> str:
    text = _clean(text)
    if text and text[-1] not in ".!?":
        text += "."
    return text


def _short(text: str, limit: int = 240) -> str:
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def _norm(text: str) -> str:
    return " ".join((text or "").lower().replace("_", " ").replace("-", " ").split())


def _hits(haystack: str, query: str) -> bool:
    words = _norm(query).split()
    text = _norm(haystack)
    return all(word in text for word in words)


def field_haystack(conn: Connection, remote_name: str, field: str) -> str:
    """Text compared against the search box for one criterion."""
    proc = conn.process
    services = []
    if proc is not None:
        services = [svc.display or svc.name for svc in proc.service_infos]
    if field == "process":
        return "" if proc is None else f"{proc.name} {proc.label} {proc.exe}"
    if field == "application":
        return "" if proc is None else identify(proc).name
    if field == "kind":
        return "" if proc is None else identify(proc).label
    if field == "pid":
        return "" if conn.pid is None else str(conn.pid)
    if field == "user":
        return "" if proc is None else proc.username
    if field == "winservice":
        return " ".join(services)
    if field == "state":
        return conn.state
    if field == "direction":
        return conn.direction
    if field == "address":
        return f"{conn.local_ip} {conn.remote_ip}"
    if field == "port":
        return f"{conn.local_port} {conn.remote_port}"
    if field == "service":
        return conn.port_use
    if field == "host":
        return remote_name
    return search_blob(conn, remote_name)


def search_blob(conn: Connection, remote_name: str) -> str:
    proc = conn.process
    parts = [
        conn.proto,
        conn.direction,
        conn.state,
        conn.local_ip,
        str(conn.local_port),
        conn.remote_ip,
        str(conn.remote_port),
        conn.port_use,
        remote_name,
        "" if conn.pid is None else str(conn.pid),
    ]
    if proc is not None:
        who = identify(proc)
        parts.extend(
            [
                who.name,
                who.label,
                proc.name,
                proc.exe,
                proc.cmdline,
                proc.username,
                proc.description,
                proc.company,
                proc.product,
                proc.parent_name,
                proc.access_note,
            ]
        )
        for svc in proc.service_infos:
            parts.extend([svc.name, svc.display, svc.description, svc.account])
    return " ".join(parts).lower()


def matches(conn: Connection, view: ViewFilter, remote_name: str = "") -> bool:
    if view.active_only and not is_active(conn.proto, conn.state, conn.remote_ip):
        return False
    if view.mode == "outbound_public":
        if not conn.public or conn.direction not in ("outbound", "unknown"):
            return False
    elif view.mode == "inbound_public":
        if not conn.public or conn.direction != "inbound":
            return False
    elif view.mode == "any_public":
        if not conn.public:
            return False
    if view.query and not _hits(field_haystack(conn, remote_name, view.field), view.query):
        return False
    return True


def select(
    snapshot: Snapshot,
    view: ViewFilter,
    names: dict[str, str] | None = None,
) -> list[Connection]:
    names = names or {}
    return [
        conn
        for conn in snapshot.connections
        if matches(conn, view, names.get(conn.remote_ip, ""))
    ]


def group_processes(
    connections: list[Connection],
) -> list[tuple[ProcessInfo, list[Connection]]]:
    buckets: dict[int, tuple[ProcessInfo, list[Connection]]] = {}
    for conn in connections:
        pid = -1 if conn.pid is None else conn.pid
        proc = conn.process or ProcessInfo(pid=pid, name="(unknown)")
        if pid not in buckets:
            buckets[pid] = (proc, [])
        buckets[pid][1].append(conn)

    def sort_key(item: tuple[ProcessInfo, list[Connection]]) -> tuple:
        proc, conns = item
        return (-len(conns), proc.label.lower(), proc.pid)

    groups = list(buckets.values())
    for _, conns in groups:
        conns.sort(key=lambda c: (c.remote_ip, c.remote_port, c.local_port))
    groups.sort(key=sort_key)
    return groups


@dataclass
class AppGroup:
    """Every process that belongs to one application or one service."""

    identity: Identity
    processes: list[tuple[ProcessInfo, list[Connection]]]

    @property
    def connections(self) -> list[Connection]:
        return [conn for _, conns in self.processes for conn in conns]

    @property
    def pids(self) -> list[int]:
        return [proc.pid for proc, _ in self.processes]


def group_applications(
    groups: list[tuple[ProcessInfo, list[Connection]]],
) -> list[AppGroup]:
    """Fold per-process groups into applications, then order by type."""
    buckets: dict[tuple, AppGroup] = {}
    for proc, conns in groups:
        who = identify(proc)
        key = (who.kind, who.key)
        if key not in buckets:
            buckets[key] = AppGroup(identity=who, processes=[])
        buckets[key].processes.append((proc, conns))
    apps = list(buckets.values())
    for app in apps:
        app.processes.sort(key=lambda item: (-len(item[1]), item[0].pid))
    apps.sort(
        key=lambda app: (
            KIND_ORDER.index(app.identity.kind),
            -len(app.connections),
            app.identity.name.lower(),
        )
    )
    return apps


def kind_totals(apps: list[AppGroup]) -> dict[str, tuple[int, int, int]]:
    """Per type: (applications, processes, connections)."""
    totals = {kind: (0, 0, 0) for kind in KIND_ORDER}
    for app in apps:
        a, p, c = totals[app.identity.kind]
        totals[app.identity.kind] = (a + 1, p + len(app.processes), c + len(app.connections))
    return totals


def listening_sockets(snapshot: Snapshot) -> list[Connection]:
    return [
        conn
        for conn in snapshot.connections
        if conn.proto == "TCP" and conn.state == "LISTEN" and conn.local_port
    ]


def bind_scope(ip: str) -> tuple[str, str]:
    """Who can reach a listening socket: text and pill class."""
    text = (ip or "").strip().strip("[]").split("%", 1)[0]
    if text in ("", "0.0.0.0", "::"):
        return "all interfaces", "open"
    if text.startswith("127.") or text == "::1":
        return "this computer only", "muted"
    return f"{text} only", "wait"


def activity_summary(proc: ProcessInfo, connections: list[Connection]) -> str:
    """One short paragraph: identity, then where the public traffic is going."""
    parts: list[str] = []
    if proc.service_infos:
        shown = [svc.display or svc.name for svc in proc.service_infos[:4]]
        extra = len(proc.service_infos) - len(shown)
        label = ", ".join(shown)
        if extra > 0:
            label += f" (+{extra} more)"
        parts.append(f"Windows service: {label}.")
        description = next(
            (_sentence(svc.description) for svc in proc.service_infos if _clean(svc.description)),
            "",
        )
        if description:
            parts.append(description)
    elif proc.description:
        sentence = proc.description.rstrip(".")
        if proc.company:
            sentence += f" ({proc.company})"
        parts.append(sentence + ".")
    elif proc.company:
        parts.append(f"Published by {proc.company}.")
    elif proc.product:
        parts.append(f"{proc.product}.")

    if proc.username:
        parts.append(f"Running as {proc.username}.")
    if proc.parent_name:
        parts.append(f"Started by {proc.parent_name}.")

    outbound = [c for c in connections if c.direction in ("outbound", "unknown")]
    inbound = [c for c in connections if c.direction == "inbound"]
    public_out = [c for c in outbound if c.public]
    private_out = [c for c in outbound if not c.public]
    if public_out:
        uses = Counter(c.port_use for c in public_out if c.port_use)
        word = "connection" if len(public_out) == 1 else "connections"
        sentence = f"{len(public_out)} outbound {word} to public addresses"
        if uses:
            top = ", ".join(f"{name} ({count})" for name, count in uses.most_common(3))
            sentence += f", mainly {top}"
        parts.append(sentence + ".")
    if private_out:
        word = "connection" if len(private_out) == 1 else "connections"
        parts.append(f"{len(private_out)} outbound {word} to private or local addresses.")
    public_in = [c for c in inbound if c.public]
    if public_in:
        word = "connection" if len(public_in) == 1 else "connections"
        parts.append(f"{len(public_in)} inbound {word} from public addresses.")
    if proc.access_note:
        parts.append(proc.access_note)
    if not parts:
        parts.append("No file description or service metadata was available for this process.")
    return " ".join(parts)


def process_heading(proc: ProcessInfo) -> str:
    if proc.service_infos:
        displays = ", ".join(
            (svc.display or svc.name) for svc in proc.service_infos[:6]
        )
        extra = len(proc.service_infos) - min(len(proc.service_infos), 6)
        if extra > 0:
            displays += f" (+{extra} more)"
        return f"{proc.label}  (PID {proc.pid})  -  {displays}"
    if proc.description:
        return f"{proc.label}  (PID {proc.pid})  -  {proc.description}"
    return f"{proc.label}  (PID {proc.pid})"


def render_process(
    proc: ProcessInfo,
    conns: list[Connection],
    names: dict[str, str] | None = None,
) -> str:
    """Text block for one process, used by the report and the detail pane."""
    names = names or {}
    who = identify(proc)
    lines: list[str] = ["-" * 78, process_heading(proc)]
    lines.append(f"Type: {who.label}  -  {who.name}")
    if proc.exe:
        lines.append(f"Path: {proc.exe}")
    if proc.username:
        lines.append(f"User: {proc.username}")
    started = _started(proc)
    if started:
        lines.append(f"Started: {started}")
    if proc.parent_name:
        parent = proc.parent_name
        if proc.ppid:
            parent += f" (PID {proc.ppid})"
        lines.append(f"Parent: {parent}")
    if proc.company and not proc.service_infos:
        lines.append(f"Publisher: {proc.company}")
    if proc.file_version:
        lines.append(f"File version: {proc.file_version}")
    accounts = sorted({svc.account for svc in proc.service_infos if svc.account})
    if accounts:
        lines.append("Service account: " + ", ".join(accounts))
    for svc in proc.service_infos:
        if _clean(svc.description):
            lines.append(f"Service {svc.display or svc.name}: {_clean(svc.description)}")
    lines.append("What it is doing: " + activity_summary(proc, conns))
    if proc.cmdline:
        lines.append("Command line: " + _short(proc.cmdline))
    lines.append("Connections:")
    for conn in conns:
        lines.append("  " + format_connection(conn, names.get(conn.remote_ip, "")))
    lines.append("")
    return "\n".join(lines)


def format_connection(conn: Connection, remote_name: str) -> str:
    remote = conn.remote_text() or "(none)"
    if remote_name:
        remote = f"{remote}  {remote_name}"
    service = f"  {conn.port_use}" if conn.port_use else ""
    return (
        f"{conn.proto:<4} {conn.direction:<11} {conn.state:<12} "
        f"{conn.local_text():<28} -> {remote}{service}"
    )


def _stamp(snapshot: Snapshot) -> str:
    return datetime.fromtimestamp(snapshot.captured_at).strftime("%Y-%m-%d %H:%M:%S")


def _started(proc: ProcessInfo) -> str:
    if not proc.create_time:
        return ""
    return datetime.fromtimestamp(proc.create_time).strftime("%Y-%m-%d %H:%M:%S")


def render_text(
    snapshot: Snapshot,
    connections: list[Connection],
    names: dict[str, str] | None = None,
    *,
    view: ViewFilter | None = None,
) -> str:
    names = names or {}
    view = view or ViewFilter()
    groups = group_processes(connections)
    distinct = sorted({c.remote_ip for c in connections if c.remote_ip})
    lines: list[str] = []
    lines.append("Public endpoint report")
    lines.append(f"Host: {_safe(snapshot.host)}")
    lines.append(f"Captured: {_stamp(snapshot)}")
    lines.append(f"Account: {_safe(snapshot.user)}")
    lines.append("Elevated: " + ("yes" if snapshot.elevated else "no"))
    lines.append(f"View: {MODE_LABELS.get(view.mode, view.mode)}")
    if view.query:
        field = dict(SEARCH_FIELDS).get(view.field, view.field)
        lines.append(f"Filter: {view.query} in {field}")
    lines.append(
        f"Processes: {len(groups)}    Connections: {len(connections)}    "
        f"Distinct remote addresses: {len(distinct)}"
    )
    totals = kind_totals(group_applications(groups))
    if any(totals[kind][0] for kind in KIND_ORDER):
        lines.append(
            "By type: "
            + "    ".join(
                f"{KIND_PLURALS[kind]}: {totals[kind][0]} ({totals[kind][1]} processes)"
                for kind in KIND_ORDER
                if totals[kind][0]
            )
        )
    if snapshot.error:
        lines.append(f"Capture error: {snapshot.error}")
    if snapshot.service_note:
        lines.append(snapshot.service_note)
    if not snapshot.elevated:
        lines.append(
            "This session is not elevated. Paths and command lines for other "
            "users' processes may be missing; re-run as Administrator for a full inventory."
        )
    lines.append("")

    if not groups:
        lines.append("No connections match this view.")
        lines.append("")
    for app in group_applications(groups):
        for proc, conns in app.processes:
            lines.append(render_process(proc, conns, names))

    lines.append("-" * 78)
    lines.append(
        "These are sockets the operating system had open at capture time. "
        "Traffic through a proxy or VPN is shown as a connection to that proxy "
        "or tunnel. Listening sockets and TIME_WAIT entries are omitted from "
        "the default view because they are not an active trip to a remote host."
    )
    lines.append("")
    return "\n".join(lines)


def _safe(text: str) -> str:
    return text or "(unknown)"


def connection_records(
    snapshot: Snapshot,
    connections: list[Connection],
    names: dict[str, str] | None = None,
) -> list[dict]:
    names = names or {}
    by_pid: dict[int, list[Connection]] = {}
    for conn in connections:
        by_pid.setdefault(-1 if conn.pid is None else conn.pid, []).append(conn)
    captured = datetime.fromtimestamp(snapshot.captured_at).isoformat(timespec="seconds")
    rows: list[dict] = []
    for conn in connections:
        proc = conn.process
        pid_key = -1 if conn.pid is None else conn.pid
        siblings = by_pid.get(pid_key, [conn])
        services = []
        descriptions = []
        if proc is not None:
            services = [svc.display or svc.name for svc in proc.service_infos]
            descriptions = [_clean(svc.description) for svc in proc.service_infos if svc.description]
        rows.append(
            {
                "captured_at": captured,
                "host": snapshot.host,
                "process": "" if proc is None else proc.name,
                "application": "" if proc is None else identify(proc).name,
                "type": "" if proc is None else identify(proc).label,
                "pid": conn.pid,
                "user": "" if proc is None else proc.username,
                "protocol": conn.proto,
                "direction": conn.direction,
                "local_address": conn.local_ip,
                "local_port": conn.local_port,
                "remote_address": conn.remote_ip,
                "remote_port": conn.remote_port,
                "remote_name": names.get(conn.remote_ip, ""),
                "state": conn.state,
                "service": conn.port_use,
                "public": conn.public,
                "process_path": "" if proc is None else proc.exe,
                "command_line": "" if proc is None else proc.cmdline,
                "file_description": "" if proc is None else proc.description,
                "publisher": "" if proc is None else proc.company,
                "service_display": " | ".join(services),
                "service_description": " | ".join(descriptions),
                "activity": "" if proc is None else activity_summary(proc, siblings),
            }
        )
    return rows


def render_csv(
    snapshot: Snapshot,
    connections: list[Connection],
    names: dict[str, str] | None = None,
) -> str:
    rows = connection_records(snapshot, connections, names)
    buffer = io.StringIO()
    fieldnames = list(rows[0].keys()) if rows else [
        "captured_at",
        "host",
        "process",
        "application",
        "type",
        "pid",
        "user",
        "protocol",
        "direction",
        "local_address",
        "local_port",
        "remote_address",
        "remote_port",
        "remote_name",
        "state",
        "service",
        "public",
        "process_path",
        "command_line",
        "file_description",
        "publisher",
        "service_display",
        "service_description",
        "activity",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def render_json(
    snapshot: Snapshot,
    connections: list[Connection],
    names: dict[str, str] | None = None,
) -> str:
    return json.dumps(
        connection_records(snapshot, connections, names),
        indent=2,
        ensure_ascii=False,
    )


_SECRET = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)"
    r"\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
)
_SECRET_FLAG = re.compile(r"(?i)((?:--password|--secret|--token)\s+)(\S+)")
_JAR = re.compile(r"[^\s\"']+\.jar", re.IGNORECASE)

SYSTEM_NAME = "WSS Monitoring Server"

_STATE_PLAIN = {
    "ESTABLISHED": "the session is open",
    "SYN_SENT": "this computer is still trying to open the connection",
    "SYN_RCVD": "a remote computer is opening a connection to this host",
    "SYN_RECV": "a remote computer is opening a connection to this host",
    "CLOSE_WAIT": "the remote side has closed the connection and this process has not finished closing its end",
    "TIME_WAIT": "the connection is already closed and is waiting to expire",
    "FIN_WAIT1": "this process has started to close the connection",
    "FIN_WAIT2": "this process is waiting for the remote side to finish closing",
    "LAST_ACK": "this process is waiting for the last close acknowledgement",
    "CLOSING": "both sides are closing the connection",
}

_PAGE_CSS = """
:root {
  --ink: #152033;
  --muted: #5d6b82;
  --line: #e6ebf2;
  --accent: #1d4ed8;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: #fff;
  color: var(--ink);
  font-family: "Segoe UI Variable Text", "Segoe UI", sans-serif;
  line-height: 1.5;
}
.wrap { max-width: 980px; margin: 0 auto; padding: 40px 28px 80px; }
.hero { padding-bottom: 8px; }
.eyebrow {
  margin: 0 0 6px;
  color: var(--accent);
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
h1 {
  margin: 0;
  font-size: 1.85rem;
  font-weight: 650;
  letter-spacing: -0.03em;
  line-height: 1.15;
}
.lede { margin: 8px 0 0; color: var(--muted); }
.meta {
  margin: 14px 0 0;
  color: var(--muted);
  font-size: 0.92rem;
}
.meta strong { color: var(--ink); font-weight: 650; }
.actions { margin: 8px 0 0; }
.actions button {
  font: inherit;
  font-size: 0.92rem;
  font-weight: 650;
  color: var(--accent);
  background: transparent;
  border: 0;
  padding: 0;
  cursor: pointer;
}
.actions button + button::before {
  content: "·";
  color: var(--muted);
  font-weight: 400;
  padding: 0 10px;
}
h2 { margin: 0; font-size: 1.12rem; letter-spacing: -0.02em; }
.process {
  padding: 28px 0 8px;
  border-top: 1px solid var(--line);
}
.empty { color: var(--muted); }
.proc-head {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  align-items: baseline;
}
.pid { color: var(--muted); font-weight: 550; font-size: 0.92rem; }
.count { color: var(--muted); font-size: 0.85rem; white-space: nowrap; }
.identity { margin: 8px 0 0; font-weight: 650; }
.activity { margin: 6px 0 0; color: #334155; }
.facts {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  column-gap: 18px;
  row-gap: 8px;
  align-items: baseline;
  margin: 14px 0 4px;
  font-size: 0.9rem;
}
.facts dt { color: var(--muted); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.table-wrap { overflow-x: auto; margin: 8px -6px 12px; }
table { width: 100%; border-collapse: collapse; }
th {
  text-align: left;
  font-size: 0.72rem;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--muted);
  font-weight: 650;
  padding: 10px 12px;
  border-bottom: 1px solid var(--line);
}
td {
  padding: 11px 12px;
  border-bottom: 1px solid var(--line);
  vertical-align: top;
  font-size: 0.92rem;
}
tr:last-child td { border-bottom: 0; }
.num { font-variant-numeric: tabular-nums; color: var(--muted); }
.mono {
  font-family: "Cascadia Mono", Consolas, ui-monospace, monospace;
  font-size: 0.8rem;
}
.subtle { color: var(--muted); font-size: 0.8rem; margin-top: 2px; }
.pill {
  display: inline-block;
  border-radius: 999px;
  padding: 2px 8px;
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.02em;
  white-space: nowrap;
}
.pill-ok { background: #e5f6ec; color: #087443; }
.pill-wait { background: #fff6db; color: #946200; }
.pill-warn { background: #ffeceb; color: #b42318; }
.pill-muted { background: #eef2f6; color: #526277; }
.pill-out { background: #e8f0ff; color: #1d4ed8; }
.pill-in { background: #f3e8ff; color: #6d28d9; }
details { margin: 8px 0 4px; }
summary {
  cursor: pointer;
  color: var(--accent);
  font-size: 0.88rem;
  font-weight: 650;
}
pre {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  margin: 8px 0 0;
  padding: 0 0 0 12px;
  border-left: 2px solid var(--line);
  font-family: "Cascadia Mono", Consolas, ui-monospace, monospace;
  font-size: 0.78rem;
  line-height: 1.45;
  color: #243044;
}
.find {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 10px 14px;
  margin-top: 18px;
}
.find input {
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
}
.find input:focus { border-bottom-color: var(--accent); }
.criterion { color: var(--muted); font-size: 0.92rem; }
.criterion select {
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
}
.criterion select:focus { border-bottom-color: var(--accent); }
.find-count { margin: 8px 0 0; color: var(--muted); font-size: 0.85rem; }
.notes {
  padding-top: 28px;
  border-top: 1px solid var(--line);
  color: var(--muted);
}
.notes h2 { margin-bottom: 8px; color: var(--ink); }
.notes ul { margin: 0; padding-left: 18px; }
.notes li + li { margin-top: 6px; }
.tiles {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin: 26px 0 6px;
}
.tile {
  font: inherit;
  text-align: left;
  color: var(--ink);
  background: #fff;
  border: 1px solid var(--line);
  border-top: 3px solid var(--tone);
  border-radius: 8px;
  padding: 12px 14px 12px;
  cursor: pointer;
}
.tile { display: flex; flex-direction: column; justify-content: flex-start; }
.tile:hover { background: #f8fafc; }
.tile.on { background: var(--soft); border-color: var(--tone); }
.tile .big { display: block; font-size: 1.7rem; font-weight: 650; letter-spacing: -0.03em; line-height: 1.1; }
.tile .name { display: block; margin-top: 2px; font-weight: 650; font-size: 0.9rem; }
.tile .sub { display: block; margin-top: 4px; color: var(--muted); font-size: 0.78rem; line-height: 1.35; }
.k-application { --tone: #1d4ed8; --soft: #eef3ff; }
.k-service { --tone: #0f766e; --soft: #e8f7f4; }
.k-windows { --tone: #64748b; --soft: #f1f4f8; }
.k-unidentified { --tone: #b7791f; --soft: #fff8e6; }
.kind-head {
  margin: 34px 0 0;
  color: var(--muted);
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}
.kind-head .n { color: var(--ink); }
.app {
  margin-top: 14px;
  padding: 18px 0 2px 18px;
  border-left: 4px solid var(--tone);
}
.app-head {
  display: flex;
  justify-content: space-between;
  gap: 16px;
  align-items: center;
}
.app-title { display: flex; align-items: center; gap: 12px; min-width: 0; }
.app-title h2 { font-size: 1.3rem; overflow-wrap: anywhere; }
.pill-kind { background: var(--soft); color: var(--tone); border: 1px solid var(--tone); }
.app .identity { margin: 4px 0 0; font-weight: 550; color: #334155; }
.why { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
.portrow {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  column-gap: 14px;
  row-gap: 6px;
  align-items: baseline;
  margin: 12px 0 2px;
  font-size: 0.88rem;
}
.portrow dt { color: var(--muted); }
.portrow dd { margin: 0; display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  background: #f4f6fa;
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 2px 8px;
  font-size: 0.82rem;
  white-space: nowrap;
}
.chip b { font-family: "Cascadia Mono", Consolas, ui-monospace, monospace; font-size: 0.8rem; }
.chip .x { color: var(--muted); }
.chip-open { background: #fff4e5; border-color: #f3cf9b; }
.chip-open .x { color: #9a4b00; }
.pill-open { background: #fff1de; color: #9a4b00; }
.app { padding-bottom: 6px; }
.app .process { border-top: 1px solid var(--line); padding: 0; margin: 0; }
.app .process:first-of-type { margin-top: 14px; }
.app .process:last-child { border-bottom: 1px solid var(--line); }
.app details.proc { margin: 0; }
.app details.proc > summary {
  display: flex;
  gap: 8px;
  align-items: baseline;
  padding: 10px 6px;
  color: var(--ink);
  font-weight: 400;
}
.app details.proc > summary { list-style: none; }
.app details.proc > summary::-webkit-details-marker { display: none; }
.app details.proc > summary::before {
  content: "▸";
  color: var(--accent);
  flex: 0 0 auto;
  width: 14px;
  margin-right: 2px;
}
.app details.proc[open] > summary::before { content: "▾"; }
.app details.proc > summary .s-name { flex: 0 0 auto; }
.app details.proc > summary:hover { background: #f8fafc; }
.s-name { font-weight: 650; }
.s-meta { color: var(--muted); font-size: 0.85rem; text-align: right; margin-left: auto; }
.proc-body { padding: 0 6px 10px 22px; }
.listening { margin-top: 44px; border-top: 1px solid var(--line); padding-top: 28px; }
.listening .lede { margin: 4px 0 0; }
.listening td.mono { white-space: nowrap; }
@media (max-width: 800px) {
  .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .app-head { flex-direction: column; align-items: flex-start; gap: 4px; }
  .wrap { padding: 28px 18px 64px; }
  .proc-head { flex-direction: column; align-items: flex-start; gap: 4px; }
  h1 { font-size: 1.55rem; }
}
@media (max-width: 560px) {
  .facts { grid-template-columns: 1fr; }
}
"""

_SEARCH_JS = r"""
function norm(value) {
  return (value || "").toLowerCase().replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim();
}
function hits(hay, q) {
  var words = norm(q).split(" ").filter(Boolean);
  var text = norm(hay);
  return words.every(function (word) { return text.indexOf(word) !== -1; });
}
function apply() {
  var query = document.getElementById("q");
  var field = document.getElementById("field");
  var status = document.getElementById("find-count");
  var empty = document.getElementById("no-matches");
  if (!query || !field) return;
  var rowFields = {state:1, direction:1, address:1, port:1, service:1, host:1};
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
  document.querySelectorAll(".app").forEach(function (app) {
    app.hidden = !app.querySelector("section.process:not([hidden])");
  });
  document.querySelectorAll(".kind-group").forEach(function (group) {
    group.hidden = !group.querySelector(".app:not([hidden])");
  });
  document.querySelectorAll(".tile").forEach(function (tile) {
    tile.classList.toggle("on", chosen === "kind" && norm(q) === tile.getAttribute("data-kind"));
  });
  var ports = document.querySelector("section.listening");
  if (ports) {
    var shownPorts = 0;
    ports.querySelectorAll("tbody tr").forEach(function (row) {
      var ok = !searching || hits(row.getAttribute("data-search") || "", q);
      row.hidden = !ok;
      if (ok) shownPorts += 1;
    });
    ports.hidden = shownPorts === 0;
  }
  status.hidden = !searching;
  status.textContent = searching
    ? connections + (connections === 1 ? " connection" : " connections")
      + " in " + processes + (processes === 1 ? " process" : " processes")
    : "";
  empty.hidden = !searching || processes > 0;
}
function pickKind(kind) {
  var q = document.getElementById("q");
  var field = document.getElementById("field");
  var same = field.value === "kind" && norm(q.value) === kind;
  field.value = same ? "all" : "kind";
  q.value = same ? "" : kind;
  apply();
}
document.getElementById("q").addEventListener("input", apply);
document.getElementById("field").addEventListener("change", apply);
"""

_LIVE_JS = r"""
var lastSig = "";
function openKeys() {
  var keys = [];
  document.querySelectorAll("#feed details[open]").forEach(function (node) {
    var section = node.closest("section");
    var summary = node.querySelector("summary");
    keys.push((section ? section.getAttribute("data-pid") : "") + "|" + (node.getAttribute("data-k") || (summary ? summary.textContent : "")));
  });
  return keys;
}
function restore(keys) {
  document.querySelectorAll("#feed details").forEach(function (node) {
    var section = node.closest("section");
    var summary = node.querySelector("summary");
    var key = (section ? section.getAttribute("data-pid") : "") + "|" + (node.getAttribute("data-k") || (summary ? summary.textContent : ""));
    if (keys.indexOf(key) !== -1) node.open = true;
  });
}
var pulling = false;
async function pull() {
  if (pulling || !window.pywebview) return;
  pulling = true;
  try {
    var data = await pywebview.api.feed();
    var pause = document.getElementById("pause");
    if (pause) pause.textContent = data.paused ? "Resume" : "Pause";
    var meta = document.getElementById("meta");
    if (meta) meta.innerHTML = data.meta;
    if (!data || data.signature === lastSig) return;
    var y = window.scrollY;
    var keys = openKeys();
    document.getElementById("feed").innerHTML = data.body;
    document.getElementById("notes").innerHTML = data.notes;
    lastSig = data.signature;
    restore(keys);
    apply();
    window.scrollTo(0, y);
  } catch (err) {
    flash("Could not refresh. Trying again.");
  } finally {
    pulling = false;
  }
}
function flash(text) {
  var node = document.getElementById("flash");
  node.hidden = !text;
  node.textContent = text || "";
}
window.addEventListener("pywebviewready", function () {
  pull();
  setInterval(pull, 1000);
  document.getElementById("pause").addEventListener("click", async function () {
    flash(await pywebview.api.toggle_pause());
    pull();
  });
  document.getElementById("copy").addEventListener("click", async function () {
    flash(await pywebview.api.copy_report());
  });
  document.getElementById("save-html").addEventListener("click", async function () {
    flash(await pywebview.api.save_report("html"));
  });
  document.getElementById("save-csv").addEventListener("click", async function () {
    flash(await pywebview.api.save_report("csv"));
  });
});
"""


def redact(text: str) -> str:
    if not text:
        return ""
    cleaned = _SECRET.sub(r"\1***", text)
    return _SECRET_FLAG.sub(r"\1***", cleaned)


def report_view() -> ViewFilter:
    """The same scope as the report: public TCP, inbound clients hidden."""
    return ViewFilter(mode="outbound_public", active_only=False)


def report_connections(snapshot: Snapshot) -> list[Connection]:
    return [
        conn
        for conn in select(snapshot, report_view())
        if conn.proto == "TCP" and conn.state not in {"LISTEN", "CLOSED", ""}
    ]


def _direction_label(conn: Connection) -> str:
    if conn.direction in {"", "unknown"}:
        return "peer"
    return conn.direction


def _service_label(conn: Connection) -> str:
    name = (conn.port_use or "").strip()
    if name:
        if name.replace("-", "").isalpha():
            return name.upper()
        return name
    port = conn.local_port if conn.direction == "inbound" else conn.remote_port
    return f"TCP {port}" if port else ""


def _service_names(proc: ProcessInfo) -> list[str]:
    names: list[str] = []
    for svc in proc.service_infos:
        label = svc.display or svc.name
        if label and label not in names:
            names.append(label)
    return names


def _subject(proc: ProcessInfo) -> str:
    services = _service_names(proc)
    if len(services) == 1:
        service = services[0]
        if proc.name and proc.name.lower() not in service.lower():
            return f"{service} ({proc.name})"
        return service
    if proc.description and proc.description.lower() != (proc.name or "").lower():
        return f"{proc.description} ({proc.name})" if proc.name else proc.description
    return proc.label


def _state_sentence(connections: list[Connection]) -> str:
    counts = Counter(item.state for item in connections)
    if len(counts) == 1:
        state = next(iter(counts))
        meaning = _STATE_PLAIN.get(state)
        if meaning:
            return f"Connection state is {state}: {meaning}."
        return f"Connection state is {state}."
    bits = [f"{count} {state}" for state, count in counts.most_common()]
    return "Connection states: " + ", ".join(bits) + "."


def _role_sentence(proc: ProcessInfo) -> str:
    services = _service_names(proc)
    if not services:
        return ""
    names = ", ".join(services)
    accounts = sorted({svc.account for svc in proc.service_infos if svc.account})
    account = f", running as {', '.join(accounts)}" if accounts else ""
    if len(services) == 1:
        return f"This process is the Windows service {names}{account}."
    return (
        f"This process hosts Windows services: {names}{account}. "
        "The TCP table does not say which of those services owns each socket."
    )


def describe_activity(
    proc: ProcessInfo,
    connections: list[Connection],
    names: dict[str, str] | None = None,
) -> str:
    """The same kind of paragraph the HTML report uses for each process."""
    names = names or {}
    hosts = {item.remote_ip for item in connections if item.remote_ip}
    directions = Counter(_direction_label(item) for item in connections)
    ports = Counter(
        (
            item.local_port if item.direction == "inbound" else item.remote_port,
            _service_label(item),
        )
        for item in connections
    )
    port_bits = []
    for (port, service), count in ports.most_common():
        label = service if service and not service.startswith("TCP ") else f"port {port}"
        if service and not service.startswith("TCP "):
            label = f"port {port} ({service})"
        if count > 1:
            label = f"{label} x{count}"
        port_bits.append(label)
    direction_bits = []
    for name in ("outbound", "peer", "inbound"):
        if directions[name]:
            direction_bits.append(f"{directions[name]} {name}")
    who = _subject(proc)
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
    role = _role_sentence(proc)
    if role:
        sentences.append(role)
    destinations: list[str] = []
    seen: set[str] = set()
    for item in connections:
        label = names.get(item.remote_ip, "") or item.remote_ip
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
    command = redact(proc.cmdline)
    jar = ""
    match = _JAR.search(command)
    if match:
        jar = match.group(0).replace("\\", "/").rsplit("/", 1)[-1]
    if jar:
        sentences.append(f"The command line launches {jar}.")
    elif command:
        sentences.append("The command line is included below.")
    elif proc.access_note:
        sentences.append(proc.access_note)
    else:
        sentences.append("The command line was not available.")
    return " ".join(sentences)


def _attr(name: str, value: str) -> str:
    return f' data-{name}="{html.escape(value, quote=True)}"'


def _pill(kind: str, text: str) -> str:
    return f'<span class="pill pill-{kind}">{html.escape(text)}</span>'


def _state_class(state: str) -> str:
    return {
        "ESTABLISHED": "ok",
        "SYN_SENT": "wait",
        "SYN_RCVD": "wait",
        "SYN_RECV": "wait",
        "CLOSE_WAIT": "warn",
        "CLOSING": "warn",
        "LAST_ACK": "warn",
        "FIN_WAIT1": "muted",
        "FIN_WAIT2": "muted",
        "TIME_WAIT": "muted",
    }.get(state, "muted")


def _direction_class(direction: str) -> str:
    return {"outbound": "out", "inbound": "in", "peer": "muted"}.get(direction, "muted")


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


def _hidden_inbound(snapshot: Snapshot) -> int:
    count = 0
    for conn in snapshot.connections:
        if conn.proto != "TCP" or not conn.public or conn.direction != "inbound":
            continue
        if conn.state in {"LISTEN", "CLOSED", ""}:
            continue
        count += 1
    return count


def _split_owned(
    connections: list[Connection],
) -> tuple[list[Connection], list[Connection]]:
    owned: list[Connection] = []
    loose: list[Connection] = []
    for conn in connections:
        if conn.pid in (None, 0):
            loose.append(conn)
        else:
            owned.append(conn)
    return owned, loose


def _connection_rows(
    connections: list[Connection],
    names: dict[str, str],
    *,
    process: str = "",
    pid: str = "",
    user: str = "",
    winservice: str = "",
) -> str:
    rows: list[str] = []
    for conn in connections:
        remote_name = names.get(conn.remote_ip, "")
        direction = _direction_label(conn)
        service = _service_label(conn)
        remote = f'<div class="mono">{html.escape(conn.remote_text())}</div>'
        if remote_name:
            remote += f'<div class="subtle">{html.escape(remote_name)}</div>'
        address = f"{conn.local_ip} {conn.remote_ip}"
        ports = f"{conn.local_port} {conn.remote_port}"
        searchable = " ".join(
            part
            for part in (
                conn.state,
                direction,
                conn.local_text(),
                conn.remote_text(),
                remote_name,
                service,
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
            + _attr("state", conn.state)
            + _attr("direction", direction)
            + _attr("address", address)
            + _attr("port", ports)
            + _attr("service", service)
            + _attr("host", remote_name)
            + _attr("search", searchable)
            + ">"
            f"<td>{_pill(_state_class(conn.state), conn.state)}</td>"
            f"<td>{_pill(_direction_class(direction), direction)}</td>"
            f'<td class="mono">{html.escape(conn.local_text())}</td>'
            f"<td>{remote}</td>"
            f"<td>{html.escape(service)}</td>"
            "</tr>"
        )
    return "".join(rows)


def _table(connections: list[Connection], names: dict[str, str], **context: str) -> str:
    return (
        '<div class="table-wrap"><table><thead><tr>'
        "<th>State</th><th>Direction</th><th>Local</th><th>Remote</th><th>Service</th>"
        "</tr></thead><tbody>"
        + _connection_rows(connections, names, **context)
        + "</tbody></table></div>"
    )


def _process_section(
    proc: ProcessInfo,
    connections: list[Connection],
    names: dict[str, str],
) -> str:
    host_count = len({item.remote_ip for item in connections if item.remote_ip})
    connection_word = "connection" if len(connections) == 1 else "connections"
    host_word = "host" if host_count == 1 else "hosts"
    services = _service_names(proc)
    winservice = "; ".join(services)
    show_parent = bool(proc.parent_name) and not (
        proc.parent_name.lower() == "services.exe" and proc.service_infos
    )
    parent = ""
    if show_parent:
        parent = proc.parent_name
        if proc.ppid:
            parent += f" (PID {proc.ppid})"
    facts = (
        _fact("Windows service", winservice)
        + _fact("Parent", parent)
        + _fact("User", proc.username)
        + _fact("Image", proc.exe)
        + _fact("Started", _started(proc))
    )
    fact_html = f'<dl class="facts">{facts}</dl>' if facts else ""
    who = identify(proc)
    pid_tag = "" if proc.label.startswith("PID ") else f' <span class="pid">PID {proc.pid}</span>'
    activity = describe_activity(proc, connections, names)
    command = redact(proc.cmdline)
    searchable = " ".join(
        part
        for part in (
            proc.name,
            proc.label,
            str(proc.pid),
            proc.username,
            activity,
            winservice,
            proc.parent_name,
            proc.exe,
            command,
            proc.description,
            proc.company,
            proc.product,
            who.name,
            who.label,
        )
        if part
    )
    return (
        '<section class="process"'
        + _attr("process", proc.label)
        + _attr("application", who.name)
        + _attr("kind", who.kind)
        + _attr("pid", str(proc.pid))
        + _attr("user", proc.username)
        + _attr("winservice", winservice)
        + _attr("search", searchable)
        + ">"
        '<details class="proc" data-k="process">'
        "<summary>"
        f'<span class="s-name">{html.escape(proc.label)}{pid_tag}</span>'
        f'<span class="s-meta">{len(connections)} {connection_word} · {host_count} public {host_word}'
        + (f" · started by {html.escape(parent)}" if parent else "")
        + "</span></summary>"
        '<div class="proc-body">'
        f'<p class="activity">{html.escape(activity)}</p>'
        + fact_html
        + _command_block("Command line", command)
        + _table(
            connections,
            names,
            process=proc.label,
            pid=str(proc.pid),
            user=proc.username,
            winservice=winservice,
        )
        + "</div></details></section>"
    )


def _chip(port: int, label: str, count: int = 0, *, open_: bool = False) -> str:
    extra = f'<span class="x">{html.escape(label)}</span>' if label else ""
    if count > 1:
        extra += f'<span class="x">×{count}</span>'
    css = "chip chip-open" if open_ else "chip"
    return f'<span class="{css}"><b>{port}</b>{extra}</span>'


def _outbound_chips(connections: list[Connection]) -> str:
    counts: Counter[int] = Counter()
    labels: dict[int, str] = {}
    for conn in connections:
        port = conn.local_port if conn.direction == "inbound" else conn.remote_port
        if not port:
            continue
        counts[port] += 1
        label = _service_label(conn)
        labels[port] = "" if label.startswith("TCP ") else label
    ordered = sorted(counts, key=lambda port: (-counts[port], port))
    return "".join(_chip(port, labels[port], counts[port]) for port in ordered)


def _listen_chips(listeners: list[Connection]) -> str:
    seen: dict[int, set[str]] = {}
    for conn in listeners:
        seen.setdefault(conn.local_port, set()).add(bind_scope(conn.local_ip)[0])
    chips = []
    for port in sorted(seen):
        scopes = seen[port]
        scope = "all interfaces" if "all interfaces" in scopes else "; ".join(sorted(scopes))
        name = service_name(port)
        label = f"{name}, {scope}" if name else scope
        chips.append(_chip(port, label, open_=scope == "all interfaces"))
    return "".join(chips)


def _app_section(
    app: AppGroup,
    names: dict[str, str],
    listeners: dict[tuple, list[Connection]],
) -> str:
    who = app.identity
    conns = app.connections
    hosts = len({item.remote_ip for item in conns if item.remote_ip})
    own_listeners = listeners.get((who.kind, who.key), [])
    processes = len(app.processes)
    process_word = "process" if processes == 1 else "processes"
    connection_word = "connection" if len(conns) == 1 else "connections"
    host_word = "host" if hosts == 1 else "hosts"
    subtitle = " · ".join(part for part in (who.subtitle, who.publisher) if part)
    rows = [
        f"<dt>Outbound to</dt><dd>{_outbound_chips(conns) or '<span class=\"subtle\">none</span>'}</dd>",
        f"<dt>Listening on</dt><dd>{_listen_chips(own_listeners) or '<span class=\"subtle\">nothing</span>'}</dd>",
    ]
    return (
        f'<div class="app k-{who.kind}">'
        '<div class="app-head">'
        '<div class="app-title">'
        f'<span class="pill pill-kind">{html.escape(who.label)}</span>'
        f"<h2>{html.escape(who.name)}</h2>"
        "</div>"
        f'<div class="count">{processes} {process_word} · {len(conns)} {connection_word}'
        f" · {hosts} public {host_word}</div>"
        "</div>"
        + (f'<p class="identity">{html.escape(subtitle)}</p>' if subtitle else "")
        + f'<p class="why">{html.escape(who.reason)}</p>'
        + f'<dl class="portrow">{"".join(rows)}</dl>'
        + "".join(_process_section(proc, pconns, names) for proc, pconns in app.processes)
        + "</div>"
    )


def _tiles(apps: list[AppGroup]) -> str:
    totals = kind_totals(apps)
    tiles = []
    for kind in KIND_ORDER:
        count, processes, connections = totals[kind]
        if kind == UNIDENTIFIED and not count:
            continue
        tiles.append(
            f'<button type="button" class="tile k-{kind}" data-kind="{kind}" '
            f"onclick=\"pickKind('{kind}')\">"
            f'<span class="big">{count}</span>'
            f'<span class="name">{html.escape(KIND_PLURALS[kind])}</span>'
            f'<span class="sub">{processes} {"process" if processes == 1 else "processes"}'
            f" · {connections} {'connection' if connections == 1 else 'connections'}<br>"
            f"{html.escape(KIND_HINTS[kind])}</span>"
            "</button>"
        )
    return f'<div class="tiles">{"".join(tiles)}</div>'


def _listening_rows(snapshot: Snapshot) -> list[dict]:
    merged: dict[tuple[int, int], dict] = {}
    for conn in listening_sockets(snapshot):
        pid = -1 if conn.pid is None else conn.pid
        proc = conn.process or ProcessInfo(pid=pid, name="(unknown)")
        who = identify(proc) if conn.process is not None else Identity(
            kind=UNIDENTIFIED,
            name="(no owning process)",
            subtitle="",
            publisher="",
            reason="",
            key=("pid", pid),
        )
        entry = merged.setdefault(
            (pid, conn.local_port),
            {"port": conn.local_port, "proc": proc, "who": who, "scopes": {}},
        )
        text, css = bind_scope(conn.local_ip)
        entry["scopes"][text] = css
    rows = list(merged.values())
    for row in rows:
        scopes = row["scopes"]
        if "all interfaces" in scopes:
            row["scope"] = ("all interfaces", "open")
        else:
            text = "; ".join(sorted(scopes))
            row["scope"] = (text, next(iter(scopes.values())))
    rows.sort(key=lambda row: (row["port"], row["proc"].pid))
    return rows


def _listening_section(snapshot: Snapshot) -> str:
    rows = _listening_rows(snapshot)
    if not rows:
        return ""
    body = []
    for row in rows:
        proc: ProcessInfo = row["proc"]
        who: Identity = row["who"]
        service = service_name(row["port"])
        scope, css = row["scope"]
        ident = f"{proc.name or proc.label} (PID {proc.pid})" if proc.pid >= 0 else "—"
        searchable = " ".join(
            part
            for part in (
                str(row["port"]),
                service,
                scope,
                who.name,
                who.label,
                proc.name,
                str(proc.pid),
                proc.username,
            )
            if part
        )
        body.append(
            "<tr" + _attr("search", searchable) + ">"
            f'<td class="mono">{row["port"]}</td>'
            f"<td>{html.escape(service.upper() if service else '')}</td>"
            f"<td>{_pill(css, scope)}</td>"
            f"<td>{html.escape(who.name)}</td>"
            f'<td><span class="pill pill-kind k-{who.kind}">{html.escape(who.label)}</span></td>'
            f'<td class="mono">{html.escape(ident)}</td>'
            "</tr>"
        )
    open_count = sum(1 for row in rows if row["scope"][1] == "open")
    return (
        '<section class="listening">'
        "<h2>Listening TCP ports</h2>"
        f'<p class="lede">{len(rows)} ports are waiting for connections; '
        f"{open_count} accept connections from other computers. "
        "These sockets have no remote address yet, so they sit outside the public-connection list above.</p>"
        '<div class="table-wrap"><table><thead><tr>'
        "<th>Port</th><th>Service</th><th>Reachable from</th>"
        "<th>Application</th><th>Type</th><th>Process</th>"
        "</tr></thead><tbody>" + "".join(body) + "</tbody></table></div>"
        "</section>"
    )


def _unattributed_section(connections: list[Connection], names: dict[str, str]) -> str:
    if not connections:
        return ""
    return (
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
        + _table(connections, names, process="unattributed", pid="0")
        + "</section>"
    )


def _report_notes(snapshot: Snapshot, *, mention_hidden: bool) -> list[str]:
    notes = [
        "Public means globally routable. Private, loopback, link-local, CGNAT "
        "(100.64.0.0/10), multicast, and documentation ranges are omitted.",
        "Outbound means this computer connected toward that address. Peer means both "
        "ports are ephemeral, so the side that opened the connection is not visible; "
        "those rows are included because the remote address is public.",
        "Type is a best guess from public metadata. An application is a program started by a "
        "signed-in user. A background service runs without a user, usually as a Windows service "
        "from a company other than Microsoft. A Windows component is part of Windows or a "
        "Microsoft service. Several processes with the same program are grouped as one application.",
        "Listening ports marked all interfaces accept connections from other computers. "
        "Ports marked this computer only are reachable from this host alone.",
        "Activity comes from the executable description, the Windows service, the "
        "command line, and the public TCP endpoints open at collection time. Packet "
        "contents are not inspected.",
        "A process hosted by svchost can contain several services. The TCP table names "
        "the process, not the individual service inside it, when more than one is hosted.",
        "Sockets reported as PID 0 are listed as unattributed. Windows does that after "
        "the owning process has closed the connection, usually while it is in TIME_WAIT.",
        "UDP endpoints are omitted. Windows does not store a remote address for them.",
    ]
    if mention_hidden:
        hidden = _hidden_inbound(snapshot)
        notes.append(
            f"Inbound connections from public clients are hidden ({hidden})."
        )
    if not snapshot.elevated:
        notes.append(
            "This window is not elevated. Some image paths and process command lines "
            "are blank. Re-run as Administrator to fill in every command line."
        )
    if snapshot.error:
        notes.append(snapshot.error)
    if snapshot.service_note:
        notes.append(snapshot.service_note)
    return notes


def render_report_parts(
    snapshot: Snapshot,
    connections: list[Connection],
    names: dict[str, str] | None = None,
    *,
    view: ViewFilter | None = None,
) -> dict[str, str]:
    """Header line, process sections, and notes for the continuous report."""
    names = names or {}
    view = view or ViewFilter()
    owned, loose = _split_owned(connections)
    groups = group_processes(owned)
    apps = group_applications(groups)
    listeners: dict[tuple, list[Connection]] = {}
    for conn in listening_sockets(snapshot):
        if conn.process is not None:
            who = identify(conn.process)
            listeners.setdefault((who.kind, who.key), []).append(conn)
    if not groups and not loose:
        body = (
            '<p class="empty">No processes currently have a TCP connection '
            "to a public IP address.</p>"
        )
    else:
        body = _tiles(apps)
        for kind in KIND_ORDER:
            members = [app for app in apps if app.identity.kind == kind]
            if not members:
                continue
            body += (
                f'<div class="kind-group"><h2 class="kind-head">{html.escape(KIND_PLURALS[kind])}'
                f' <span class="n">{len(members)}</span></h2>'
                + "".join(_app_section(app, names, listeners) for app in members)
                + "</div>"
            )
        body += _unattributed_section(loose, names)
    body += _listening_section(snapshot)
    elevation = "Administrator" if snapshot.elevated else "Not elevated"
    process_count = len(groups)
    app_count = len(apps)
    meta = (
        f"<strong>{html.escape(snapshot.host or '(unknown)')}</strong>"
        f" · Updated {html.escape(_stamp(snapshot))}"
        f" · {elevation}"
        f" · {app_count} applications and services"
        f" · {process_count} processes"
        f" · {len(connections)} public connections"
        f" · {len(loose)} unattributed"
    )
    if view.mode == "outbound_public":
        meta += f" · {_hidden_inbound(snapshot)} inbound hidden"
    notes = "".join(
        f"<li>{html.escape(note)}</li>"
        for note in _report_notes(snapshot, mention_hidden=view.mode == "outbound_public")
    )
    signature_rows = []
    for conn in connections:
        proc = conn.process
        services = ""
        command = ""
        image = ""
        if proc is not None:
            services = "|".join(_service_names(proc))
            command = proc.cmdline
            image = proc.exe
        signature_rows.append(
            (
                conn.key,
                conn.state,
                names.get(conn.remote_ip, ""),
                services,
                command,
                image,
                identify(proc).kind if proc is not None else "",
            )
        )
    signature_rows.append(sorted(
            (-1 if c.pid is None else c.pid, c.local_port, c.local_ip)
            for c in listening_sockets(snapshot)
        ))
    return {
        "meta": meta,
        "body": body,
        "notes": f"<h2>Notes</h2><ul>{notes}</ul>",
        "signature": repr(signature_rows),
    }


def _page(
    *,
    meta: str,
    body: str,
    notes: str,
    live: bool,
) -> str:
    actions = ""
    flash = ""
    script = "<script>" + _SEARCH_JS + "</script>"
    if live:
        actions = (
            '<p class="actions">'
            '<button type="button" id="pause">Pause</button>'
            '<button type="button" id="copy">Copy report</button>'
            '<button type="button" id="save-html">Save HTML</button>'
            '<button type="button" id="save-csv">Save CSV</button>'
            "</p>"
        )
        flash = '<p class="find-count" id="flash" hidden></p>'
        script = "<script>" + _SEARCH_JS + _LIVE_JS + "</script>"
    notes_html = f'<section class="notes" id="notes">{notes}</section>' if notes or live else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(SYSTEM_NAME)} public connections</title>
<style>
{_PAGE_CSS}
</style>
</head>
<body>
<div class="wrap">
<header class="hero">
<p class="eyebrow">Public connections</p>
<h1>{html.escape(SYSTEM_NAME)}</h1>
<p class="lede">Applications, background services, and Windows components on this computer that use TCP, grouped by the program they belong to. Each process is listed under its application.</p>
<p class="meta" id="meta">{meta}</p>
{actions}
<form class="find" role="search" onsubmit="return false">
<input id="q" type="search" placeholder="Search" aria-label="Search" autocomplete="off" spellcheck="false">
<label class="criterion">in
<select id="field" aria-label="Search criteria">
<option value="all">all fields</option>
<option value="application">application name</option>
<option value="kind">type</option>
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
{flash}
</header>
<div id="feed">
{body}
</div>
{notes_html}
</div>
{script}
</body>
</html>
"""


def render_html(
    snapshot: Snapshot,
    connections: list[Connection],
    names: dict[str, str] | None = None,
    *,
    view: ViewFilter | None = None,
) -> str:
    parts = render_report_parts(snapshot, connections, names, view=view)
    return _page(meta=parts["meta"], body=parts["body"], notes=parts["notes"], live=False)


def render_live_page() -> str:
    return _page(meta="Collecting connections…", body="", notes="", live=True)
