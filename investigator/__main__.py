"""Run from the project root with python -m investigator."""
import argparse
import json
from pathlib import Path
import sys
from xml.etree.ElementTree import ParseError

from .advisory import advise
from .correlate import investigate
from .ingest import read_events
from .report import html


def analyze(folder, *, llm=False):
    events = read_events(folder)
    report = investigate(events)
    if llm and report["findings"]:
        finding = report["findings"][0]
        keys = set(finding["primary"] + finding["context"])
        try:
            finding["advisory"] = advise([e.card() for e in events if e.id in keys])
        except (RuntimeError, ValueError) as exc:
            print(f"Optional review unavailable: {exc}", file=sys.stderr)
            finding["advisory"] = {"status": "unavailable"}
    return report


def main():
    parser = argparse.ArgumentParser(description="Trace file writes, loads and network context")
    parser.add_argument("input", type=Path, nargs="?", default=Path("demo"))
    parser.add_argument("--out", type=Path, default=Path("out"), help="Report folder")
    parser.add_argument("--llm", action="store_true", help="Request optional review of the first finding")
    args = parser.parse_args()
    try:
        if args.out.resolve().is_relative_to(args.input.resolve()):
            parser.error("use an output directory outside the input")
        report = analyze(args.input, llm=args.llm)
        args.out.mkdir(parents=True, exist_ok=True)
        for name, data in [("report.json", json.dumps(report, indent=2, ensure_ascii=False)),
                           ("report.html", html(report))]:
            dest = args.out / name
            if dest.is_symlink():
                parser.error("report path may not be a symbolic link")
            dest.write_text(data + "\n", encoding="utf8")
    except (OSError, ValueError, ParseError) as exc:
        parser.error(str(exc))
    print(f"{len(report['events'])} records | {len(report['findings'])} finding(s)")
    for i, row in enumerate(report["findings"], 1):
        print(f"#{i:02d}  primary: {', '.join(row['primary'])}  context: {', '.join(row['context']) or '-'}")
        if "advisory" in row:
            print("Optional review:", row["advisory"]["status"])
    print("Open", args.out / "report.html")


if __name__ == "__main__":
    main()
