"""Command-line entry point: python -m logalyzer <file> [--json] [--top N]."""
from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
