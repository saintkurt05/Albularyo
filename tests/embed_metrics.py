#!/usr/bin/env python3
"""Copy docs/benchmark.md into README.md between the BENCHMARK markers.

Usage: python3 tests/embed_metrics.py [README.md] [docs/benchmark.md]
"""
import sys
from pathlib import Path

START, END = "<!-- BENCHMARK:START -->", "<!-- BENCHMARK:END -->"


def main():
    root = Path(__file__).resolve().parent.parent
    readme = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "README.md"
    fragment = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "docs" / "benchmark.md"
    try:
        text = readme.read_bytes().decode("utf-8")
        table = fragment.read_bytes().decode("utf-8").strip()
    except OSError as err:
        sys.exit(f"embed_metrics: {err}")
    if text.count(START) != 1 or text.count(END) != 1 or text.index(START) > text.index(END):
        sys.exit(f"embed_metrics: {readme} needs exactly one {START} followed by one {END}")
    before, rest = text.split(START)
    after = rest.split(END)[1]
    updated = f"{before}{START}\n{table}\n{END}{after}"
    if updated != text:
        readme.write_bytes(updated.encode("utf-8"))
    print(f"{readme.name}: benchmark table {'updated' if updated != text else 'already current'}")


if __name__ == "__main__":
    main()
