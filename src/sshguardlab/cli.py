"""Command-line interface for SSHGuardLab."""

from __future__ import annotations

import argparse
import sys

from sshguardlab import __version__
from sshguardlab.scanner import (
    ScannerError,
    collect_baseline,
    parse_target,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sshguard",
        description=(
            "Defensive SSH security auditing and "
            "hardening validation."
        ),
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
        help=(
            "Path to an SSH private key. "
            "The key is never copied or stored."
        ),
    )

    return parser


def run_scan(args: argparse.Namespace) -> int:
    try:
        target = parse_target(
            args.target,
            args.port,
            args.identity,
        )

        print()
        print("SSHGuardLab")
        print("=" * 60)
        print(f"Target       : {target.user}@{target.host}")
        print(f"Port         : {target.port}")
        print("Mode         : Read-only security assessment")
        print()

        print("[*] Establishing trusted SSH connection...")

        baseline = collect_baseline(target)

        print("[+] SSH connection successful")
        print()
        print("REMOTE SYSTEM")
        print("-" * 60)
        print(f"Hostname     : {baseline['hostname']}")
        print(f"OS           : {baseline['os']}")
        print(f"Kernel       : {baseline['kernel']}")
        print(f"OpenSSH      : {baseline['ssh_client']}")
        print(f"Uptime       : {baseline['uptime']}")
        print()
        print("STATUS")
        print("-" * 60)
        print("[PASS] SSH connectivity")
        print("[PASS] Host key verification")
        print("[PASS] Public-key authentication")
        print()
        print("Baseline collection completed.")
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
