"""Command line and window entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from tcpview import __version__
from tcpview.report import ViewFilter, render_csv, render_html, render_json, render_text, select
from tcpview.resolve import resolve_many
from tcpview.snapshot import Inspector


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tcpview",
        description=(
            "Show processes on this computer that are connected to public IP "
            "addresses, and what those processes are doing."
        ),
    )
    parser.add_argument("--version", action="version", version=f"TCPView 2026 {__version__}")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Print a report and exit instead of opening the window",
    )
    parser.add_argument(
        "--mode",
        choices=("outbound_public", "inbound_public", "any_public", "all"),
        default="outbound_public",
        help="Which sockets to include (default: active outbound trips to public IPs)",
    )
    parser.add_argument(
        "--include-idle",
        action="store_true",
        help="Also include listening sockets and TIME_WAIT entries",
    )
    parser.add_argument("--filter", default="", help="Keep rows whose text contains this")
    parser.add_argument("--csv", metavar="FILE", help="Write the rows as CSV")
    parser.add_argument("--json", metavar="FILE", help="Write the rows as JSON")
    parser.add_argument("--html", metavar="FILE", help="Write an HTML report")
    parser.add_argument("--no-resolve", action="store_true", help="Skip reverse DNS")
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Do not print the text report (use with --csv, --json, or --html)",
    )
    return parser


def run_once(args: argparse.Namespace) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass
    snapshot = Inspector().capture(wait_for_services=True)
    view = ViewFilter(
        mode=args.mode,
        active_only=not args.include_idle,
        query=args.filter,
    )
    names: dict[str, str] = {}
    if not args.no_resolve:
        ips = [conn.remote_ip for conn in snapshot.connections if conn.public]
        print(f"Resolving {len(set(ips))} public names...", file=sys.stderr)
        names = resolve_many(ips)
    shown = select(snapshot, view, names)
    if args.csv:
        Path(args.csv).write_text(render_csv(snapshot, shown, names), encoding="utf-8-sig")
        print(f"Wrote {args.csv}", file=sys.stderr)
    if args.json:
        Path(args.json).write_text(render_json(snapshot, shown, names), encoding="utf-8")
        print(f"Wrote {args.json}", file=sys.stderr)
    if args.html:
        Path(args.html).write_text(
            render_html(snapshot, shown, names, view=view),
            encoding="utf-8",
        )
        print(f"Wrote {args.html}", file=sys.stderr)
    if not args.quiet:
        text = render_text(snapshot, shown, names, view=view)
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    if snapshot.error:
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    one_shot = args.once or args.csv or args.json or args.html
    if one_shot:
        return run_once(args)
    try:
        from tcpview.gui import launch
    except Exception as exc:
        print(f"Could not open the window ({exc}). Printing a report instead.", file=sys.stderr)
        args.once = True
        return run_once(args)
    launch()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
