"""SSH authentication security checks."""

from __future__ import annotations

from sshguardlab.models import Finding, Severity, Status


def evaluate_sshd_config(config: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []

    root_login = config.get("permitrootlogin")

    if root_login == "no":
        findings.append(
            Finding(
                finding_id="SSH-AUTH-001",
                title="Root login disabled",
                category="Authentication",
                status=Status.PASS,
                severity=Severity.NONE,
                evidence="PermitRootLogin no",
            )
        )
    elif root_login is not None:
        findings.append(
            Finding(
                finding_id="SSH-AUTH-001",
                title="Root login is not fully disabled",
                category="Authentication",
                status=Status.WARN,
                severity=Severity.MEDIUM,
                evidence=f"PermitRootLogin {root_login}",
                recommendation="Consider setting PermitRootLogin to no.",
            )
        )

    password_auth = config.get("passwordauthentication")

    if password_auth == "no":
        findings.append(
            Finding(
                finding_id="SSH-AUTH-002",
                title="Password authentication disabled",
                category="Authentication",
                status=Status.PASS,
                severity=Severity.NONE,
                evidence="PasswordAuthentication no",
            )
        )
    elif password_auth == "yes":
        findings.append(
            Finding(
                finding_id="SSH-AUTH-002",
                title="Password authentication enabled",
                category="Authentication",
                status=Status.WARN,
                severity=Severity.MEDIUM,
                evidence="PasswordAuthentication yes",
                recommendation=(
                    "Where operationally appropriate, use public-key "
                    "authentication and disable password authentication."
                ),
            )
        )

    public_key = config.get("pubkeyauthentication")

    if public_key == "yes":
        findings.append(
            Finding(
                finding_id="SSH-AUTH-003",
                title="Public-key authentication enabled",
                category="Authentication",
                status=Status.PASS,
                severity=Severity.NONE,
                evidence="PubkeyAuthentication yes",
            )
        )

    max_auth = config.get("maxauthtries")

    if max_auth is not None:
        try:
            value = int(max_auth)

            if value <= 3:
                findings.append(
                    Finding(
                        finding_id="SSH-AUTH-004",
                        title="Authentication attempts restricted",
                        category="Authentication",
                        status=Status.PASS,
                        severity=Severity.NONE,
                        evidence=f"MaxAuthTries {value}",
                    )
                )
            else:
                findings.append(
                    Finding(
                        finding_id="SSH-AUTH-004",
                        title="Authentication attempt limit can be hardened",
                        category="Authentication",
                        status=Status.WARN,
                        severity=Severity.LOW,
                        evidence=f"MaxAuthTries {value}",
                        recommendation=(
                            "Consider reducing MaxAuthTries after validating "
                            "the operational impact."
                        ),
                    )
                )

        except ValueError:
            findings.append(
                Finding(
                    finding_id="SSH-AUTH-004",
                    title="Unable to interpret MaxAuthTries",
                    category="Authentication",
                    status=Status.INFO,
                    severity=Severity.NONE,
                    evidence=f"MaxAuthTries {max_auth}",
                )
            )

    return findings
