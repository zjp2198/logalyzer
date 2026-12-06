"""Parse common log line formats into structured records.

Supported formats (auto-detected per line):
  * Apache/Nginx combined access log:
        203.0.113.7 - - [06/Dec/2026:10:15:32 +0800] "GET /index.html HTTP/1.1" 200 5123 "ref" "ua" 0.042
  * Syslog-ish lines with a level token:
        2026-12-06 10:15:32 INFO  app started
        2026-12-06T10:15:32Z ERROR db connection failed
  * Anything else is kept as an unparsed line (still counted).
"""
import re
from collections import Counter
from dataclasses import dataclass, field

LEVELS = ("TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "CRITICAL", "FATAL")

ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)'
    r'(?: "[^"]*" "[^"]*")?(?: (?P<duration>[\d.]+))?\s*$'
)
SYSLOG_RE = re.compile(
    r'^(?P<time>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)'
    r'\s+(?P<level>[A-Z]+)\b\s*(?P<message>.*)$'
)
IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


@dataclass
class Record:
    kind: str  # "access" | "syslog" | "raw"
    level: str | None = None
    ip: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    bytes: int | None = None
    duration: float | None = None
    message: str | None = None
    raw: str = ""


def parse_line(line: str) -> Record:
    line = line.rstrip("\n")
    m = ACCESS_RE.match(line)
    if m:
        return Record(
            kind="access",
            ip=m.group("ip"),
            method=m.group("method"),
            path=m.group("path"),
            status=int(m.group("status")),
            bytes=None if m.group("bytes") == "-" else int(m.group("bytes")),
            duration=float(m.group("duration")) if m.group("duration") else None,
            raw=line,
        )
    m = SYSLOG_RE.match(line)
    if m and m.group("level") in LEVELS:
        level = m.group("level")
        if level == "WARNING":
            level = "WARN"
        return Record(
            kind="syslog",
            level=level,
            message=m.group("message"),
            raw=line,
        )
    # Fallback: look for a bare level token or IP anywhere in the line.
    level = next((lvl for lvl in LEVELS if f" {lvl} " in f" {line} "), None)
    ip_m = IP_RE.search(line)
    return Record(
        kind="raw",
        level="WARN" if level == "WARNING" else level,
        ip=ip_m.group(0) if ip_m else None,
        raw=line,
    )


@dataclass
class Summary:
    total: int = 0
    parsed: int = 0
    unparsed: int = 0
    by_level: Counter = field(default_factory=Counter)
    by_status: Counter = field(default_factory=Counter)
    by_ip: Counter = field(default_factory=Counter)
    by_path: Counter = field(default_factory=Counter)
    by_method: Counter = field(default_factory=Counter)
    total_bytes: int = 0
    slowest: list = field(default_factory=list)  # (duration, path, status)
    errors: list = field(default_factory=list)   # raw lines at ERROR+

    def to_dict(self) -> dict:
        return {
            "total_lines": self.total,
            "parsed_lines": self.parsed,
            "unparsed_lines": self.unparsed,
            "by_level": dict(self.by_level),
            "by_status": {str(k): v for k, v in self.by_status.items()},
            "top_ips": self.by_ip.most_common(10),
            "top_paths": self.by_path.most_common(10),
            "by_method": dict(self.by_method),
            "total_bytes": self.total_bytes,
            "slowest_requests": [
                {"duration_s": d, "path": p, "status": s} for d, p, s in self.slowest
            ],
            "error_lines": self.errors[:20],
        }


def analyze(lines, top_n: int = 10) -> Summary:
    summary = Summary()
    for line in lines:
        if not line.strip():
            continue
        summary.total += 1
        rec = parse_line(line)
        if rec.kind == "raw":
            summary.unparsed += 1
        else:
            summary.parsed += 1
        if rec.level:
            summary.by_level[rec.level] += 1
            if rec.level in ("ERROR", "CRITICAL", "FATAL"):
                summary.errors.append(rec.raw)
        if rec.ip:
            summary.by_ip[rec.ip] += 1
        if rec.status is not None:
            summary.by_status[rec.status] += 1
        if rec.path:
            summary.by_path[rec.path] += 1
        if rec.method:
            summary.by_method[rec.method] += 1
        if rec.bytes:
            summary.total_bytes += rec.bytes
        if rec.duration is not None and rec.path:
            summary.slowest.append((rec.duration, rec.path, rec.status))
    summary.slowest.sort(reverse=True)
    summary.slowest = summary.slowest[:top_n]
    return summary
