"""Command-line interface.

    python -m recon check-scope 192.168.56.102
    python -m recon scan 192.168.56.0/24 --profile standard
    python -m recon analyze data/samples/lab_scan.xml
"""

import argparse
import sys
from datetime import datetime
from pathlib import Path

from recon import ai
from recon.parser import parse_nmap_xml
from recon.report import render_report
from recon.rules import analyze, severity_counts
from recon.scanner import PROFILES, ScannerError, run_scan
from recon.scope import Scope, ScopeError

REPORTS_DIR = Path("reports")


def _analyze_and_report(xml_path: Path, scope_file: str, use_ai: bool, out: str | None) -> Path:
    scan = parse_nmap_xml(xml_path)
    findings = analyze(scan)
    counts = severity_counts(findings)
    print(f"[+] {len(scan.hosts)} live hosts, {len(findings)} findings "
          f"(Critical {counts['Critical']}, High {counts['High']}, Medium {counts['Medium']})")

    try:
        engagement = Scope.load(scope_file).engagement
    except ScopeError:
        engagement = "Lab assessment"

    summary, error = None, None
    if use_ai and findings:
        print("[*] Asking the local model for a summary (this can take a minute)...")
        try:
            summary = ai.summarize(scan, findings)
            for warning in summary.warnings:
                print(f"[!] AI check: {warning}")
        except RuntimeError as exc:
            error = str(exc)
            print(f"[!] AI summary skipped: {error}")
    elif not use_ai:
        error = "disabled with --no-ai"

    REPORTS_DIR.mkdir(exist_ok=True)
    path = Path(out) if out else REPORTS_DIR / f"report_{datetime.now():%Y%m%d-%H%M%S}.md"
    path.write_text(render_report(scan, findings, summary, engagement, error), encoding="utf-8")
    print(f"[+] Report written to {path}")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="recon", description="AI Recon Assistant")
    parser.add_argument("--scope", default="scope.yaml", help="Scope file (default: scope.yaml)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check-scope", help="Check whether a target is in scope")
    p_check.add_argument("target")

    p_scan = sub.add_parser("scan", help="Scan an in-scope target, then analyze it")
    p_scan.add_argument("target")
    p_scan.add_argument("--profile", choices=list(PROFILES), default="standard")
    p_scan.add_argument("--no-ai", action="store_true")
    p_scan.add_argument("--out")

    p_an = sub.add_parser("analyze", help="Analyze an existing nmap XML file")
    p_an.add_argument("xml")
    p_an.add_argument("--no-ai", action="store_true")
    p_an.add_argument("--out")

    args = parser.parse_args(argv)
    try:
        if args.command == "check-scope":
            network = Scope.load(args.scope).check(args.target)
            print(f"[+] {args.target} is in scope ({network.num_addresses} address(es)).")
        elif args.command == "scan":
            print(f"[*] Scanning {args.target} with profile '{args.profile}'...")
            xml = run_scan(args.target, args.profile, args.scope)
            print(f"[+] Scan saved to {xml}")
            _analyze_and_report(xml, args.scope, not args.no_ai, args.out)
        else:
            _analyze_and_report(Path(args.xml), args.scope, not args.no_ai, args.out)
    except (ScopeError, ScannerError, ValueError, FileNotFoundError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
