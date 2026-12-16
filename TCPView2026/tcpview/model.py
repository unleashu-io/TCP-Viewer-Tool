"""Records captured from the local connection table."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ServiceInfo:
    name: str
    display: str
    description: str
    account: str
    state: str


@dataclass
class ProcessInfo:
    pid: int
    name: str = ""
    exe: str = ""
    cmdline: str = ""
    username: str = ""
    create_time: float | None = None
    ppid: int | None = None
    parent_name: str = ""
    description: str = ""
    company: str = ""
    product: str = ""
    file_version: str = ""
    service_infos: list[ServiceInfo] = field(default_factory=list)
    service_via: str = ""
    lineage: list[tuple[int, str]] = field(default_factory=list)
    access_note: str = ""

    @property
    def label(self) -> str:
        if self.name:
            return self.name
        if self.pid == 4:
            return "System"
        if self.pid < 0:
            return "(no owning process)"
        return f"PID {self.pid}"


@dataclass
class Connection:
    proto: str
    pid: int | None
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    public: bool
    direction: str
    port_use: str
    process: ProcessInfo | None = None

    @property
    def key(self) -> str:
        pid = "" if self.pid is None else str(self.pid)
        return (
            f"{self.proto}|{pid}|{self.local_ip}|{self.local_port}|"
            f"{self.remote_ip}|{self.remote_port}"
        )

    def endpoint(self, ip: str, port: int) -> str:
        if not ip and not port:
            return ""
        if ":" in ip:
            return f"[{ip}]:{port}"
        return f"{ip}:{port}"

    def local_text(self) -> str:
        return self.endpoint(self.local_ip, self.local_port)

    def remote_text(self) -> str:
        if not self.remote_ip:
            return ""
        return self.endpoint(self.remote_ip, self.remote_port)


@dataclass
class Snapshot:
    captured_at: float
    host: str
    elevated: bool
    user: str
    connections: list[Connection]
    service_note: str = ""
    error: str = ""
