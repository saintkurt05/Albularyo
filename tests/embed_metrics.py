#!/usr/bin/env python3
"""Write the benchmark tables into README.md between the BENCHMARK markers.

The numbers come from web/data/metrics.json, which `make bench` generates.
Everything outside the markers is left alone.

Usage: python3 tests/embed_metrics.py [README.md] [metrics.json]
"""
import json
import sys
from pathlib import Path

START, END = "<!-- BENCHMARK:START -->", "<!-- BENCHMARK:END -->"


def percent(ratio):
    return "n/a" if ratio is None else f"{ratio * 100:.1f}%"


def cell(text):
    """Keep a value inside its table cell and out of the page's HTML."""
    text = " ".join(str(text).split())
    return text.replace("&", "&amp;").replace("<", "&lt;").replace("|", "\\|")


def table(header, align, rows):
    lines = [header, align]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join(lines)


def details(summary, body):
    # GitHub renders the table only with blank lines around it.
    return f"<details>\n<summary>{summary}</summary>\n\n{body}\n\n</details>"


def render(m):
    attack = m["tp"] + m["fn"]
    benign = m["fp"] + m["tn"]
    scores = table(
        "| Precision | Recall | F1 |",
        "|---:|---:|---:|",
        [[f"**{percent(m[key])}**" for key in ("precision", "recall", "f1")]],
    )
    counts = (
        f"{m['cases']} labeled (file, IP) cases in {m['files']} synthetic logs written for this "
        f"project: {attack} attack, {benign} benign.\n"
        f"Caught {m['tp']}, missed {m['fn']}, false alarms {m['fp']}, cleared {m['tn']}."
    )
    categories = table(
        "| Category | Label | Cases | Flagged | Correct |",
        "|---|---|---:|---:|---:|",
        [
            [f"`{cell(c['category'])}`", cell(c["label"]), str(c["cases"]), str(c["flagged"]),
             str(c["correct"])]
            for c in m["categories"]
        ],
    )
    parts = [scores, counts, details("Results per category", categories)]
    if m["errors"]:
        errors = table(
            "| Result | File | IP | Category | What happened |",
            "|---|---|---|---|---|",
            [
                [cell(e["kind"].replace("_", " ")), f"`{cell(e['file'])}`", f"`{cell(e['ip'])}`",
                 f"`{cell(e['category'])}`", cell(e["note"])]
                for e in m["errors"]
            ],
        )
        summary = f"Every miss ({m['fn']}) and false alarm ({m['fp']})"
        parts.append(details(summary, errors))
    return "\n\n".join(parts)


def main():
    root = Path(__file__).resolve().parent.parent
    readme = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "README.md"
    metrics = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "web" / "data" / "metrics.json"
    try:
        text = readme.read_bytes().decode("utf-8")
        tables = render(json.loads(metrics.read_bytes().decode("utf-8")))
    except (OSError, ValueError) as err:
        sys.exit(f"embed_metrics: {err}")
    except (KeyError, TypeError) as err:
        sys.exit(f"embed_metrics: {metrics} is not a metrics file: {err!r}")
    if text.count(START) != 1 or text.count(END) != 1 or text.index(START) > text.index(END):
        sys.exit(f"embed_metrics: {readme} needs exactly one {START} followed by one {END}")
    before, rest = text.split(START)
    after = rest.split(END)[1]
    updated = f"{before}{START}\n{tables}\n{END}{after}"
    if updated != text:
        readme.write_bytes(updated.encode("utf-8"))
    print(f"{readme.name}: benchmark tables {'updated' if updated != text else 'already current'}")


if __name__ == "__main__":
    main()
