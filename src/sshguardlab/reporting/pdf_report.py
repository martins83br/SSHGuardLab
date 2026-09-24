"""Professional PDF reporting for SSHGuardLab."""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from sshguardlab import __version__
from sshguardlab.models import Finding
from sshguardlab.scanner import Target


def create_pdf_report(
    target: Target,
    baseline: dict[str, str],
    findings: list[Finding],
) -> tuple[Path, str]:
    """Create a professional PDF security assessment report."""

    timestamp = datetime.now(UTC)

    reports_dir = Path("reports")
    reports_dir.mkdir(parents=True, exist_ok=True)

    filename = (
        f"sshguard-{timestamp.strftime('%Y%m%dT%H%M%SZ')}.pdf"
    )
    path = reports_dir / filename

    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="SSHGuardLab Security Assessment",
        author="SSHGuardLab",
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=24,
        leading=28,
        spaceAfter=5 * mm,
    )

    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        fontSize=11,
        textColor=colors.HexColor("#555555"),
        spaceAfter=8 * mm,
    )

    section_style = ParagraphStyle(
        "Section",
        parent=styles["Heading2"],
        fontSize=15,
        leading=18,
        spaceBefore=6 * mm,
        spaceAfter=3 * mm,
    )

    finding_title_style = ParagraphStyle(
        "FindingTitle",
        parent=styles["Heading3"],
        fontSize=11,
        leading=14,
        spaceAfter=2 * mm,
    )

    body_style = ParagraphStyle(
        "Body",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13,
    )

    small_style = ParagraphStyle(
        "Small",
        parent=styles["BodyText"],
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#555555"),
    )

    story = []

    story.append(Paragraph("SSHGuardLab", title_style))
    story.append(
        Paragraph(
            "SSH Security Assessment Report",
            subtitle_style,
        )
    )

    story.append(
        Table(
            [
                ["Target", target.host],
                ["Port", str(target.port)],
                ["Hostname", baseline.get("hostname", "Unknown")],
                ["Operating System", baseline.get("os", "Unknown")],
                ["OpenSSH", baseline.get("ssh_client", "Unknown")],
                [
                    "Generated",
                    timestamp.strftime("%Y-%m-%d %H:%M:%S UTC"),
                ],
            ],
            colWidths=[42 * mm, 125 * mm],
            style=[
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#ECEFF1")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CCCCCC")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ],
        )
    )

    counts = Counter(f.status.value for f in findings)

    story.append(Paragraph("Security Summary", section_style))

    summary_data = [
        ["PASS", "WARN", "FAIL", "INFO"],
        [
            str(counts.get("PASS", 0)),
            str(counts.get("WARN", 0)),
            str(counts.get("FAIL", 0)),
            str(counts.get("INFO", 0)),
        ],
    ]

    summary_table = Table(
        summary_data,
        colWidths=[41 * mm] * 4,
        rowHeights=[9 * mm, 13 * mm],
    )

    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#E8F5E9")),
                ("BACKGROUND", (1, 0), (1, 0), colors.HexColor("#FFF8E1")),
                ("BACKGROUND", (2, 0), (2, 0), colors.HexColor("#FFEBEE")),
                ("BACKGROUND", (3, 0), (3, 0), colors.HexColor("#E3F2FD")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("FONTSIZE", (0, 1), (-1, 1), 16),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CCCCCC")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )

    story.append(summary_table)

    story.append(Paragraph("Technical Findings", section_style))

    status_colors = {
        "PASS": "#2E7D32",
        "WARN": "#ED6C02",
        "FAIL": "#C62828",
        "INFO": "#1565C0",
    }

    for finding in findings:
        status_color = status_colors.get(
            finding.status.value,
            "#555555",
        )

        finding_content = [
            Paragraph(
                (
                    f'<font color="{status_color}">'
                    f"<b>{finding.status.value}</b>"
                    f"</font> &nbsp; "
                    f"<b>{finding.finding_id}</b> — "
                    f"{finding.title}"
                ),
                finding_title_style,
            ),
            Table(
                [
                    ["Category", finding.category],
                    ["Severity", finding.severity.value],
                    ["Evidence", finding.evidence],
                ],
                colWidths=[30 * mm, 137 * mm],
                style=[
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    (
                        "BACKGROUND",
                        (0, 0),
                        (0, -1),
                        colors.HexColor("#F5F5F5"),
                    ),
                    (
                        "LINEBELOW",
                        (0, 0),
                        (-1, -1),
                        0.25,
                        colors.HexColor("#DDDDDD"),
                    ),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ],
            ),
        ]

        if finding.recommendation:
            finding_content.extend(
                [
                    Spacer(1, 2 * mm),
                    Paragraph(
                        "<b>Recommendation</b>",
                        body_style,
                    ),
                    Paragraph(
                        finding.recommendation,
                        body_style,
                    ),
                ]
            )

        finding_content.append(Spacer(1, 5 * mm))

        story.append(KeepTogether(finding_content))

    story.append(Paragraph("Assessment Scope", section_style))

    story.append(
        Paragraph(
            "This report was generated from a read-only assessment of an "
            "authorized SSH target. Findings represent observed configuration "
            "and security posture at the time of collection. A warning does "
            "not necessarily represent an exploitable vulnerability.",
            body_style,
        )
    )

    story.append(Spacer(1, 6 * mm))

    story.append(
        Paragraph(
            (
                f"Generated by SSHGuardLab v{__version__}. "
                "The SSH private key and authentication credentials are not "
                "embedded in this report."
            ),
            small_style,
        )
    )

    doc.build(story)

    digest = hashlib.sha256(path.read_bytes()).hexdigest()

    return path, digest
