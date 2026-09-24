from sshguardlab.checks.authentication import evaluate_sshd_config
from sshguardlab.models import Status


def test_current_lab_baseline():
    config = {
        "permitrootlogin": "no",
        "passwordauthentication": "no",
        "pubkeyauthentication": "yes",
        "maxauthtries": "6",
    }

    findings = evaluate_sshd_config(config)

    assert len(findings) == 4

    by_id = {finding.finding_id: finding for finding in findings}

    assert by_id["SSH-AUTH-001"].status == Status.PASS
    assert by_id["SSH-AUTH-002"].status == Status.PASS
    assert by_id["SSH-AUTH-003"].status == Status.PASS
    assert by_id["SSH-AUTH-004"].status == Status.WARN
