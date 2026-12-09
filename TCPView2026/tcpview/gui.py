"""Live window. It shows the same continuous report as the HTML page."""

from __future__ import annotations

import ctypes
import socket
import threading
import time
from ctypes import wintypes
from datetime import datetime
from pathlib import Path

import webview

from tcpview.model import Snapshot
from tcpview.report import (
    SYSTEM_NAME,
    render_csv,
    render_html,
    render_live_page,
    render_report_parts,
    render_text,
    report_connections,
    report_view,
)
from tcpview.resolve import HostResolver
from tcpview.snapshot import Inspector, current_user, is_elevated


class Collector(threading.Thread):
    """Refresh the connection table off the UI thread."""

    def __init__(self) -> None:
        super().__init__(name="collector", daemon=True)
        self.inspector = Inspector()
        self.interval = 2.0
        self.paused = False
        self.force = False
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._lock = threading.Lock()
        self.latest: Snapshot | None = None

    def run(self) -> None:
        self.inspector.start_service_loader()
        while not self._stop.is_set():
            if self.force or not self.paused:
                self.force = False
                try:
                    snap = self.inspector.capture()
                except Exception as exc:
                    snap = Snapshot(
                        captured_at=time.time(),
                        host=socket.gethostname(),
                        elevated=is_elevated(),
                        user=current_user(),
                        connections=[],
                        error=str(exc),
                    )
                with self._lock:
                    self.latest = snap
            self._wake.wait(self.interval)
            self._wake.clear()

    def take(self) -> Snapshot | None:
        with self._lock:
            snap = self.latest
            self.latest = None
            return snap

    def refresh_now(self) -> None:
        self.force = True
        self._wake.set()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()


class Bridge:
    """Functions the page calls. State stays private so it is not exposed."""

    def __init__(self, collector: Collector, resolver: HostResolver) -> None:
        self._collector = collector
        self._resolver = resolver
        self._window: webview.Window | None = None
        self._snapshot: Snapshot | None = None
        self._names: dict[str, str] = {}

    def feed(self) -> dict:
        snap = self._collector.take()
        if snap is not None:
            self._snapshot = snap
        snap = self._snapshot
        if snap is None:
            return {
                "meta": "Collecting connections…",
                "body": "",
                "notes": "",
                "signature": "",
                "paused": self._collector.paused,
            }
        self._names = self._resolver.names_for([conn.remote_ip for conn in snap.connections])
        shown = report_connections(snap)
        parts = render_report_parts(snap, shown, self._names, view=report_view())
        parts["paused"] = self._collector.paused
        return parts

    def toggle_pause(self) -> str:
        self._collector.paused = not self._collector.paused
        if not self._collector.paused:
            self._collector.refresh_now()
            return "Resumed."
        return "Paused."

    def copy_report(self) -> str:
        snap = self._snapshot
        if snap is None:
            return "Still collecting."
        shown = report_connections(snap)
        text = render_text(snap, shown, self._names, view=report_view())
        try:
            _clipboard(text)
        except OSError as exc:
            return str(exc)
        processes = {conn.pid for conn in shown}
        return f"Copied the report ({len(processes)} processes, {len(shown)} connections)."

    def save_report(self, kind: str) -> str:
        snap = self._snapshot
        window = self._window
        if snap is None or window is None:
            return "Still collecting."
        shown = report_connections(snap)
        stamp = datetime.fromtimestamp(snap.captured_at).strftime("%Y%m%d-%H%M%S")
        reports = Path(__file__).resolve().parent.parent / "reports"
        reports.mkdir(exist_ok=True)
        if kind == "csv":
            filename = f"public-connections-{snap.host}-{stamp}.csv"
            file_types = ("CSV (*.csv)",)
            payload = render_csv(snap, shown, self._names)
            encoding = "utf-8-sig"
        else:
            filename = f"public-connections-{snap.host}-{stamp}.html"
            file_types = ("HTML (*.html)",)
            payload = render_html(snap, shown, self._names, view=report_view())
            encoding = "utf-8"
        try:
            chosen = window.create_file_dialog(
                webview.FileDialog.SAVE,
                directory=str(reports),
                save_filename=filename,
                file_types=file_types,
            )
        except Exception as exc:
            return f"Could not open the save dialog ({exc})."
        if not chosen:
            return ""
        path = Path(chosen[0])
        try:
            path.write_text(payload, encoding=encoding)
        except OSError as exc:
            return str(exc)
        return f"Wrote {path}"


def _clipboard(text: str) -> None:
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.CloseClipboard.restype = wintypes.BOOL
    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.restype = wintypes.HGLOBAL
    data = text.encode("utf-16-le") + b"\x00\x00"
    if not user32.OpenClipboard(None):
        raise OSError("Could not open the clipboard.")
    handle = None
    try:
        user32.EmptyClipboard()
        handle = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not handle:
            raise OSError("Could not allocate clipboard memory.")
        locked = kernel32.GlobalLock(handle)
        if not locked:
            raise OSError("Could not lock clipboard memory.")
        ctypes.memmove(locked, data, len(data))
        kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(CF_UNICODETEXT, handle):
            raise OSError("Could not put the report on the clipboard.")
        handle = None
    finally:
        user32.CloseClipboard()
        if handle:
            kernel32.GlobalFree(handle)


def _keep_current(window: webview.Window, stop: threading.Event) -> None:
    """Ask the page for a new capture every couple of seconds.

    The page timer can stall when the window is in the background. This loop
    runs in Python, so the records stay current either way.
    """
    misses = 0
    while not stop.is_set():
        try:
            window.evaluate_js("if (window.pull) pull();")
            misses = 0
        except Exception:
            misses += 1
            if misses > 5:
                return
        stop.wait(2.0)


def launch() -> None:
    collector = Collector()
    resolver = HostResolver()
    bridge = Bridge(collector, resolver)
    stop_refresh = threading.Event()
    collector.start()
    window = webview.create_window(
        f"Public connections — {SYSTEM_NAME}",
        html=render_live_page(),
        js_api=bridge,
        width=1100,
        height=860,
        min_size=(880, 640),
        background_color="#FFFFFF",
        text_select=True,
    )
    bridge._window = window

    def begin() -> None:
        threading.Thread(
            target=_keep_current,
            args=(window, stop_refresh),
            name="refresh",
            daemon=True,
        ).start()

    try:
        webview.start(begin)
    finally:
        stop_refresh.set()
        collector.stop()
        resolver.shutdown()
