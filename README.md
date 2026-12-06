# logalyzer

A zero-dependency Python CLI that analyzes log files and prints a useful summary:
log levels, HTTP status codes, top IPs, top paths, slowest requests, and error lines.

## Requirements

- Python 3.9+ (standard library only, nothing to install)

## Usage

```bash
# Analyze an access log
python -m logalyzer /var/log/nginx/access.log

# Pipe from stdin
tail -n 1000 /var/log/app.log | python -m logalyzer

# Machine-readable output
python -m logalyzer access.log --json

# Show only the top 5 entries
python -m logalyzer access.log --top 5
```

## Supported formats (auto-detected per line)

- **Apache/Nginx combined access logs** — IP, method, path, status, bytes,
  optional trailing request duration in seconds.
- **Syslog-style lines** — `2026-12-06 10:15:32 INFO message` (ISO timestamps,
  `TRACE`/`DEBUG`/`INFO`/`WARN`/`ERROR`/`CRITICAL`/`FATAL`).
- Anything else is counted as unparsed but still included in the totals.

## Example output

```
Lines: 6  (parsed 5, unparsed 1)

By level:
  ERROR        1  #
  INFO         1  #
  WARN         1  #

By HTTP status:
  200          2
  401          1

Top IPs:
  203.0.113.7    2

Slowest requests:
    1.250s  200  /slow
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
