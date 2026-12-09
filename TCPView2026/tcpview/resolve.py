"""Background and one-shot reverse DNS for public remotes."""

from __future__ import annotations

import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from tcpview.classify import is_public_ip


def lookup(ip: str, timeout: float) -> str:
    """Resolve one address. Returns an empty string when there is no PTR."""
    if not ip or not is_public_ip(ip):
        return ""
    box: dict[str, str] = {}

    def run() -> None:
        try:
            box["name"] = socket.gethostbyaddr(ip)[0]
        except OSError:
            box["name"] = ""

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(timeout)
    return box.get("name", "")


def resolve_many(ips: list[str], timeout: float = 0.8, workers: int = 8) -> dict[str, str]:
    unique: list[str] = []
    seen: set[str] = set()
    for ip in ips:
        if ip and ip not in seen and is_public_ip(ip):
            seen.add(ip)
            unique.append(ip)
    names: dict[str, str] = {}
    if not unique:
        return names
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dns") as pool:
        futures = {pool.submit(lookup, ip, timeout): ip for ip in unique}
        for future in as_completed(futures):
            ip = futures[future]
            try:
                names[ip] = future.result()
            except Exception:
                names[ip] = ""
    return names


class HostResolver:
    """Cache PTR lookups and fill them in without blocking the UI."""

    def __init__(self, timeout: float = 1.0, workers: int = 6) -> None:
        self.timeout = timeout
        self._cache: dict[str, tuple[str, float]] = {}
        self._inflight: set[str] = set()
        self._lock = threading.Lock()
        self._generation = 0
        self._pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dns")

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    def get(self, ip: str) -> str:
        if not ip or not is_public_ip(ip):
            return ""
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(ip)
            if hit and hit[1] > now:
                return hit[0]
            if ip not in self._inflight:
                self._inflight.add(ip)
                self._pool.submit(self._resolve, ip)
            return hit[0] if hit else ""

    def names_for(self, ips: list[str]) -> dict[str, str]:
        return {ip: self.get(ip) for ip in ips if ip}

    def _resolve(self, ip: str) -> None:
        name = lookup(ip, self.timeout)
        ttl = 600.0 if name else 120.0
        with self._lock:
            self._cache[ip] = (name, time.monotonic() + ttl)
            self._inflight.discard(ip)
            self._generation += 1

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
