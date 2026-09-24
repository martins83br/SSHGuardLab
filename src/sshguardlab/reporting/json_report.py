"""JSON evidence reporting for SSHGuardLab."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sshguardlab.models import Finding
from sshguardlab.scanner import Target


def _finding_to_dict(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.finding_id,
        "category": finding.category,
        "title": finding.title,
        "status": finding.status.value,
        "severity": finding.severity.value,
        "evidence": finding.evidence,
        "recommendation": finding.recommendation,
    }


def create_report(
    target: Target,
    baseline: dict[str, str],
    findings: list[Finding],
) -> tuple[Path, str]:
    timestamp = datetime.now(UTC)

    report = {
        "metadata": {
            "tool": "SSHGuardLab",
            "report_version": "1",
            "generated_at": timestamp.isoformat(),
        },
        "target": {
            "host": target.host,
            "port": target.port,
        },
        "system": baseline,
        "findings": [
            _finding_to_dict(finding)
            for finding in findings
        ],
    }

    reports_directory = Path("reports")
    reports_directory.mkdir(parents=True, exist_ok=True)

    filename = (
        "sshguard-"
        + timestamp.strftime("%Y%m%dT%H%M%SZ")
        + ".json"
    )

    path = reports_directory / filename

    serialized = json.dumps(
        report,
        indent=2,
        sort_keys=True,
        ensure_ascii=False,
    )

    path.write_text(serialized + "\n", encoding="utf-8")

    digest = hashlib.sha256(
        path.read_bytes()
    ).hexdigest()

    return path, digest
