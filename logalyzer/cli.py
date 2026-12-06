"""CLI front end for logalyzer."""
import argparse
import json
import sys

from . import __version__
from .parser import analyze


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="logalyzer",
        description="Analyze log files: levels, status codes, top IPs/paths, slowest requests.",
    )
    p.add_argument("file", nargs="?", type=argparse.FileType("r"),
                   default=sys.stdin, help="log file (default: stdin)")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    p.add_argument("--top", type=int, default=10, help="how many top entries to show (default 10)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _bar(n: int, width: int = 40) -> str:
    return "#" * n if n <= width else "#" * width


def render_text(summary) -> str:
    d = summary.to_dict()
    out = [f"Lines: {d['total_lines']}  (parsed {d['parsed_lines']}, unparsed {d['unparsed_lines']})"]
    if d["by_level"]:
        out.append("\nBy level:")
        for lvl, n in sorted(d["by_level"].items()):
            out.append(f"  {lvl:<9} {n:>6}  {_bar(n)}")
    if d["by_status"]:
        out.append("\nBy HTTP status:")
        for code, n in sorted(d["by_status"].items()):
            out.append(f"  {code:<9} {n:>6}")
    if d["by_method"]:
        out.append("\nBy method: " + ", ".join(f"{m} {n}" for m, n in sorted(d["by_method"].items())))
    if d["top_ips"]:
        out.append("\nTop IPs:")
        for ip, n in d["top_ips"]:
            out.append(f"  {ip:<16} {n}")
    if d["top_paths"]:
        out.append("\nTop paths:")
        for path, n in d["top_paths"]:
            out.append(f"  {n:>4}  {path}")
    if d["total_bytes"]:
        out.append(f"\nTotal bytes served: {d['total_bytes']}")
    if d["slowest_requests"]:
        out.append("\nSlowest requests:")
        for r in d["slowest_requests"]:
            out.append(f"  {r['duration_s']:>7.3f}s  {r['status']}  {r['path']}")
    if d["error_lines"]:
        out.append("\nError lines (first 20):")
        out.extend(f"  {line}" for line in d["error_lines"])
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    summary = analyze(args.file, top_n=args.top)
    if args.json:
        print(json.dumps(summary.to_dict(), indent=2))
    else:
        sys.stdout.write(render_text(summary))
    return 0
