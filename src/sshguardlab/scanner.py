"""Secure SSH scanner implementation."""

from __future__ import annotations

import ipaddress
import pathlib
import re
import subprocess
from dataclasses import dataclass

TARGET_PATTERN = re.compile(
    r"^(?P<user>[A-Za-z0-9._-]+)@(?P<host>[A-Za-z0-9.-]+)$"
)


@dataclass(frozen=True)
class Target:
    user: str
    host: str
    port: int
    identity: pathlib.Path | None = None


class ScannerError(RuntimeError):
    """Raised when an SSHGuardLab scan cannot be completed."""


def parse_target(
    value: str,
    port: int,
    identity: str | None,
) -> Target:
    match = TARGET_PATTERN.fullmatch(value)

    if not match:
        raise ScannerError(
            "Target must use the format user@hostname or user@IP."
        )

    if not 1 <= port <= 65535:
        raise ScannerError("SSH port must be between 1 and 65535.")

    user = match.group("user")
    host = match.group("host")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        if (
            len(host) > 253
            or host.startswith(".")
            or host.endswith(".")
            or ".." in host
        ):
            raise ScannerError("Invalid hostname.")

    identity_path: pathlib.Path | None = None

    if identity:
        identity_path = pathlib.Path(identity).expanduser().resolve()

        if not identity_path.is_file():
            raise ScannerError(
                f"SSH identity file does not exist: {identity_path}"
            )

    return Target(
        user=user,
        host=host,
        port=port,
        identity=identity_path,
    )


def run_remote_command(
    target: Target,
    command: str,
    timeout: int = 15,
) -> str:
    ssh_command = [
        "ssh",
        "-p",
        str(target.port),
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "LogLevel=ERROR",
    ]

    if target.identity:
        ssh_command.extend(
            [
                "-o",
                "IdentitiesOnly=yes",
                "-i",
                str(target.identity),
            ]
        )

    ssh_command.append(f"{target.user}@{target.host}")
    ssh_command.append(command)

    try:
        result = subprocess.run(
            ssh_command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScannerError("SSH connection timed out.") from exc
    except OSError as exc:
        raise ScannerError(f"Unable to execute SSH: {exc}") from exc

    if result.returncode != 0:
        error = result.stderr.strip() or "Unknown SSH error."
        raise ScannerError(error)

    return result.stdout.strip()


def collect_baseline(target: Target) -> dict[str, str]:
    commands = {
        "hostname": "hostname",
        "kernel": "uname -srmo",
        "os": (
            "if [ -r /etc/os-release ]; then "
            ". /etc/os-release && printf '%s' \"$PRETTY_NAME\"; "
            "else uname -s; fi"
        ),
        "ssh_client": "ssh -V 2>&1",
        "uptime": "uptime -p 2>/dev/null || uptime",
    }

    results: dict[str, str] = {}

    for name, command in commands.items():
        results[name] = run_remote_command(target, command)

    return results


def collect_sshd_config(target: Target) -> dict[str, str]:
    """Collect selected values from the effective OpenSSH server configuration."""

    command = (
        "sudo -n /usr/sbin/sshd -T | "
        "grep -E "
        "'^(port|permitrootlogin|passwordauthentication|"
        "pubkeyauthentication|maxauthtries|loglevel) '"
    )

    output = run_remote_command(target, command)

    config: dict[str, str] = {}

    for line in output.splitlines():
        parts = line.strip().split(None, 1)

        if len(parts) != 2:
            continue

        key, value = parts
        config[key.lower()] = value.strip().lower()

    return config
