"""Command-line interface for SSHGuardLab."""

from __future__ import annotations

import argparse
import sys
from collections import Counter

from sshguardlab import __version__
from sshguardlab.checks.authentication import evaluate_sshd_config
from sshguardlab.models import Finding
from sshguardlab.reporting.json_report import create_report
from sshguardlab.reporting.pdf_report import create_pdf_report
from sshguardlab.scanner import (
    ScannerError,
    collect_baseline,
    collect_sshd_config,
    parse_target,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sshguard",
        description="Defensive SSH security auditing and hardening validation.",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser(
        "scan",
        help="Audit an authorized SSH server.",
    )

    scan_parser.add_argument(
        "target",
        help="Authorized target in user@host format.",
    )

    scan_parser.add_argument(
        "--port",
        type=int,
        default=22,
        help="SSH port (default: 22).",
    )

    scan_parser.add_argument(
        "--identity",
        help="Path to an SSH private key.",
    )

    scan_parser.add_argument(
        "--pdf",
        action="store_true",
        help="Generate a visual PDF security report.",
    )

    scan_parser.add_argument(
        "--report",
        action="store_true",
        help="Generate a JSON evidence report.",
    )

    return parser


def print_finding(finding: Finding) -> None:
    print(
        f"[{finding.status.value}] "
        f"{finding.finding_id} - {finding.title}"
    )

    print(f"       Evidence: {finding.evidence}")

    if finding.recommendation:
        print(f"       Recommendation: {finding.recommendation}")

    print()


def run_scan(args: argparse.Namespace) -> int:
    try:
        target = parse_target(
            args.target,
            args.port,
            args.identity,
        )

        print()
        print("SSHGuardLab")
        print("=" * 64)
        print(f"Target       : {target.user}@{target.host}")
        print(f"Port         : {target.port}")
        print("Mode         : Read-only security assessment")
        print()

        print("[*] Establishing trusted SSH connection...")

        baseline = collect_baseline(target)

        print("[+] SSH connection successful")
        print()

        print("REMOTE SYSTEM")
        print("-" * 64)
        print(f"Hostname     : {baseline['hostname']}")
        print(f"OS           : {baseline['os']}")
        print(f"Kernel       : {baseline['kernel']}")
        print(f"OpenSSH      : {baseline['ssh_client']}")
        print(f"Uptime       : {baseline['uptime']}")
        print()

        print("[*] Collecting effective sshd configuration...")

        sshd_config = collect_sshd_config(target)

        print("[+] Configuration collected")
        print()

        findings = evaluate_sshd_config(sshd_config)

        print("AUTHENTICATION SECURITY")
        print("-" * 64)

        for finding in findings:
            print_finding(finding)

        counts = Counter(
            finding.status.value for finding in findings
        )

        print("SUMMARY")
        print("-" * 64)
        print(f"PASS         : {counts.get('PASS', 0)}")
        print(f"WARN         : {counts.get('WARN', 0)}")
        print(f"FAIL         : {counts.get('FAIL', 0)}")
        print(f"INFO         : {counts.get('INFO', 0)}")
        if args.report:
            report_path, report_hash = create_report(
                target,
                baseline,
                findings,
            )

            print()
            print("EVIDENCE REPORT")
            print("-" * 64)
            print(f"Report       : {report_path}")
            print(f"SHA-256      : {report_hash}")

        if args.pdf:
            pdf_path, pdf_hash = create_pdf_report(
                target,
                baseline,
                findings,
            )

            print()
            print("PDF SECURITY REPORT")
            print("-" * 64)
            print(f"Report       : {pdf_path}")
            print(f"SHA-256      : {pdf_hash}")

        print()
        print("Assessment completed.")
        print()

        return 0

    except ScannerError as exc:
        print()
        print(f"[ERROR] {exc}", file=sys.stderr)
        print()
        return 1


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "scan":
        return run_scan(args)

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
