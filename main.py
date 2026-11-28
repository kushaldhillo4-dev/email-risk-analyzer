"""Command-line interface for the Email Risk Analyzer.

Usage:
    python main.py                 # paste an email interactively
    python main.py --file mail.eml # analyze a saved .eml or .txt file
    python main.py --file mail.eml --json
"""
import argparse
import json
from pathlib import Path

from analyzer import analyze, analyze_eml


def read_pasted() -> str:
    print("Paste the email content, then type END on its own line and press Enter:")
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "END":
            break
        lines.append(line)
    return "\n".join(lines)


def print_report(result) -> None:
    print("\n--- Email Risk Analysis ---")
    print(f"Risk Level: {result.level}")
    print(f"Risk Score: {result.score}")
    if not result.findings:
        print("\nNo obvious suspicious patterns detected.")
        return
    print("\nFindings:")
    for f in sorted(result.findings, key=lambda x: -x.points):
        line = f"  [+{f.points}] {f.message}"
        if f.evidence:
            line += f"  ({f.evidence})"
        print(line)
    print("\nThis is a heuristic tool. It can miss scams and flag safe mail.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Heuristic phishing/scam email analyzer")
    parser.add_argument("--file", help="path to a .eml or .txt file")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a report")
    args = parser.parse_args()

    if args.file:
        path = Path(args.file)
        if path.suffix.lower() == ".eml":
            result = analyze_eml(path)
        else:
            result = analyze(path.read_text(encoding="utf-8", errors="replace"))
    else:
        result = analyze(read_pasted())

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print_report(result)


if __name__ == "__main__":
    main()
