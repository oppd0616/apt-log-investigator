"""Run from the project root with python -m investigator."""
import argparse
import json
from pathlib import Path
import sys
from xml.etree.ElementTree import ParseError

from .advisory import MAX_CARDS, advise
from .correlate import investigate
from .ingest import read_events
from .report import html


def _select_cards_for_review(events, finding):
    """Provide full scenario context (up to MAX_CARDS) so stage-1 retrieval filters real noise."""
    if len(events) <= MAX_CARDS:
        return [e.card() for e in events]
    pinned = set(finding["primary"] + finding["context"])
    picked = [e for e in events if e.id in pinned]
    for e in events:
        if len(picked) >= MAX_CARDS:
            break
        if e.id not in pinned:
            picked.append(e)
    picked.sort(key=lambda e: (e.ts, e.id))
    return [e.card() for e in picked]


def analyze(folder, *, llm=False):
    events = read_events(folder)
    report = investigate(events)
    if llm and report["findings"]:
        finding = report["findings"][0]
        try:
            finding["advisory"] = advise(_select_cards_for_review(events, finding))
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
