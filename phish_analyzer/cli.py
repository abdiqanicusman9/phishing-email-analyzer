"""Command-line interface: python -m phish_analyzer <file.eml> [--json] [--dns]"""

from __future__ import annotations

import argparse
import json
import sys

from .analyzer import analyze_file

COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m", "info": "\033[90m"}
RESET = "\033[0m"


def print_report(path: str, report, color: bool) -> None:
    c = (lambda s, k: f"{COLORS.get(k, '')}{s}{RESET}") if color else (lambda s, k: s)
    print("=" * 64)
    print(f"File:     {path}")
    print(f"Subject:  {report.subject}")
    print(f"From:     {report.from_display} <{report.from_address}>")
    if report.reply_to:
        print(f"Reply-To: {report.reply_to}")
    print("Auth:     " + "  ".join(f"{k.upper()}={v}" for k, v in report.auth.items()
                                   if k in ("spf", "dkim", "dmarc")))
    print(f"Links:    {len(report.links)} found")
    print("-" * 64)
    if not report.findings:
        print("No issues found.")
    for f in sorted(report.findings, key=lambda f: -f.weight):
        label = c(f"{f.severity.upper():<6}", f.severity)
        print(f"  [{label}] {f.category:<11} {f.message}")
    print("-" * 64)
    verdict_color = "high" if report.score >= 60 else "medium" if report.score >= 30 else "info"
    print(f"Risk score: {report.score}/100  ->  {c(report.verdict, verdict_color)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phish-analyzer",
                                     description="Analyze .eml files for signs of phishing.")
    parser.add_argument("files", nargs="+", help="one or more .eml files")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument("--dns", action="store_true",
                        help="also look up the sender's SPF/DMARC records (needs dnspython)")
    parser.add_argument("--no-color", action="store_true", help="disable colored output")
    args = parser.parse_args(argv)

    results, worst = {}, 0
    for path in args.files:
        try:
            report = analyze_file(path, dns_lookup=args.dns)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        worst = max(worst, report.score)
        if args.json:
            results[path] = report.to_dict()
        else:
            print_report(path, report, color=not args.no_color and sys.stdout.isatty())

    if args.json:
        print(json.dumps(results, indent=2))
    # exit code 1 when anything looks like phishing, handy for scripts
    return 1 if worst >= 60 else 0


if __name__ == "__main__":
    sys.exit(main())
