# SSHGuardLab

> Defensive SSH security auditing, evidence reporting, and automated hardening validation.

SSHGuardLab is a Python-based cybersecurity project designed to audit the effective security configuration of authorized OpenSSH servers.

Instead of only inspecting configuration files, SSHGuardLab connects to a target through SSH, collects the effective `sshd` configuration, evaluates security controls, identifies potential hardening opportunities, and generates evidence that can be used to validate remediation.

The project also includes an Ansible-based lab for safely applying and validating SSH hardening changes.

## Security Workflow

```text
        SSH Target
            │
            ▼
    ┌─────────────────┐
    │ SSHGuardLab     │
    │ Read-Only Audit │
    └────────┬────────┘
             │
             ▼
    Effective sshd Configuration
             │
             ▼
    Security Findings
    PASS / WARN / FAIL / INFO
             │
       ┌─────┴─────┐
       ▼           ▼
   JSON Report   PDF Report
                    │
                    ▼
              SHA-256 Evidence
                    │
                    ▼
             Ansible Hardening
                    │
                    ▼
              Validation Scan
```

The goal is to demonstrate a complete defensive security lifecycle:

**Audit → Detect → Remediate → Validate**

---

## Features

### SSH Security Auditing

SSHGuardLab performs a read-only assessment of an authorized SSH server and collects information such as:

- Operating system
- Kernel version
- OpenSSH version
- System uptime
- Effective `sshd` configuration

The scanner evaluates the effective SSH configuration instead of relying only on static configuration-file contents.

### Authentication Security Checks

Current authentication checks include:

| Check | Description |
|---|---|
| `SSH-AUTH-001` | Detect whether SSH root login is disabled |
| `SSH-AUTH-002` | Detect whether password authentication is disabled |
| `SSH-AUTH-003` | Verify that public-key authentication is enabled |
| `SSH-AUTH-004` | Evaluate the configured authentication attempt limit |

Findings are classified as:

```text
PASS
WARN
FAIL
INFO
```

### Secure SSH Execution

The scanner uses defensive SSH execution practices including:

- `BatchMode=yes`
- `StrictHostKeyChecking=yes`
- `IdentitiesOnly=yes`
- Connection timeout
- Argument-based subprocess execution
- No `shell=True`
- No password or private-key storage

An SSH private key can be explicitly supplied with `--identity`.

### Evidence Reports

SSHGuardLab can generate machine-readable JSON evidence:

```bash
sshguard scan user@server \
  --identity ~/.ssh/id_ed25519 \
  --report
```

Reports are stored under:

```text
reports/
```

Generated reports are excluded from Git by default.

### PDF Security Assessment

A visual PDF security assessment can also be generated:

```bash
sshguard scan user@server \
  --identity ~/.ssh/id_ed25519 \
  --pdf
```

The PDF includes system information, findings, evidence, recommendations, and an assessment summary.

SSHGuardLab also calculates a SHA-256 digest of the generated report so its integrity can be independently verified.

Example:

```text
PDF SECURITY REPORT
----------------------------------------------------------------
Report  : reports/sshguard-YYYYMMDDTHHMMSSZ.pdf
SHA-256 : <sha256-digest>
```

### Automated SSH Hardening with Ansible

The project contains an Ansible lab demonstrating controlled remediation of an SSH finding.

The current hardening role manages:

```text
MaxAuthTries
```

The workflow uses:

- Ansible roles
- Variables
- Handlers
- Configuration validation with `sshd -t`
- Configuration backups
- SSH service reload
- Check mode / dry-run
- Diff inspection
- Post-remediation validation

The default lab value is:

```yaml
sshguard_max_auth_tries: 3
```

This is a lab hardening baseline and should be evaluated against the operational requirements of each environment.

---

## Project Structure

```text
SSHGuardLab/
├── src/
│   └── sshguardlab/
│       ├── checks/
│       │   ├── authentication.py
│       │   ├── crypto.py
│       │   ├── exposure.py
│       │   ├── logs.py
│       │   └── permissions.py
│       ├── reporting/
│       │   ├── json_report.py
│       │   ├── pdf_report.py
│       │   └── terminal.py
│       ├── cli.py
│       ├── models.py
│       └── scanner.py
│
├── lab/
│   └── ansible/
│       ├── inventory/
│       │   └── lab.ini.example
│       ├── playbooks/
│       │   └── harden_ssh.yml
│       └── roles/
│           └── ssh_hardening/
│               ├── defaults/
│               ├── handlers/
│               └── tasks/
│
├── reports/
├── tests/
├── ansible.cfg
├── pyproject.toml
├── requirements.txt
├── SECURITY.md
└── README.md
```

---

## Requirements

SSHGuardLab requires:

- Python 3.12+
- OpenSSH client
- Network access to an authorized SSH server
- SSH public-key authentication

For the optional hardening lab:

- Ansible Core
- A Linux SSH target
- Authorized privilege escalation on the target

---

## Installation

Clone the repository:

```bash
git clone https://github.com/martins83br/SSHGuardLab.git
cd SSHGuardLab
```

Create an isolated Python environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install SSHGuardLab:

```bash
pip install .
```

Verify the installation:

```bash
sshguard --help
```

### Development Installation

For development:

```bash
pip install -e ".[dev]"
```

This installs the development dependencies used by the project, including pytest and Ruff.

### Ansible Lab Installation

To install SSHGuardLab with the Ansible lab dependencies:

```bash
pip install ".[lab]"
```

To install both development and lab dependencies:

```bash
pip install -e ".[dev,lab]"
```

A minimal `requirements.txt` is also provided for users who prefer:

```bash
pip install -r requirements.txt
```

---

## Usage

Basic syntax:

```bash
sshguard scan user@server
```

Using a specific SSH private key:

```bash
sshguard scan user@server \
  --identity ~/.ssh/id_ed25519
```

Using a custom SSH port:

```bash
sshguard scan user@server \
  --port 2222 \
  --identity ~/.ssh/id_ed25519
```

Generate JSON evidence:

```bash
sshguard scan user@server \
  --identity ~/.ssh/id_ed25519 \
  --report
```

Generate a PDF security assessment:

```bash
sshguard scan user@server \
  --identity ~/.ssh/id_ed25519 \
  --pdf
```

---

## Example Assessment

Example output before remediation:

```text
AUTHENTICATION SECURITY
----------------------------------------------------------------
[PASS] SSH-AUTH-001 - Root login disabled
       Evidence: PermitRootLogin no

[PASS] SSH-AUTH-002 - Password authentication disabled
       Evidence: PasswordAuthentication no

[PASS] SSH-AUTH-003 - Public-key authentication enabled
       Evidence: PubkeyAuthentication yes

[WARN] SSH-AUTH-004 - Authentication attempt limit can be hardened
       Evidence: MaxAuthTries 6

SUMMARY
----------------------------------------------------------------
PASS : 3
WARN : 1
FAIL : 0
INFO : 0
```

After controlled remediation:

```text
[PASS] SSH-AUTH-004 - Authentication attempts restricted
       Evidence: MaxAuthTries 3

SUMMARY
----------------------------------------------------------------
PASS : 4
WARN : 0
FAIL : 0
INFO : 0
```

This demonstrates that SSHGuardLab can be used not only to identify a hardening opportunity but also to validate that remediation changed the effective SSH configuration.

---

## Ansible Hardening Lab

Copy the example inventory:

```bash
cp lab/ansible/inventory/lab.ini.example \
   lab/ansible/inventory/lab.ini
```

Edit the local inventory with your authorized lab target.

The real `lab.ini` is intentionally excluded from Git.

### Test Connectivity

```bash
ansible \
  -i lab/ansible/inventory/lab.ini \
  ssh_lab \
  -m ping
```

### Dry Run

Always inspect the proposed change first:

```bash
ansible-playbook \
  -i lab/ansible/inventory/lab.ini \
  lab/ansible/playbooks/harden_ssh.yml \
  --check \
  --diff \
  --ask-become-pass
```

### Apply Hardening

After reviewing the dry-run output:

```bash
ansible-playbook \
  -i lab/ansible/inventory/lab.ini \
  lab/ansible/playbooks/harden_ssh.yml \
  --diff \
  --ask-become-pass
```

After applying SSH changes, verify that a new SSH session can be established before closing any existing administrative session.

Then run SSHGuardLab again:

```bash
sshguard scan user@server \
  --identity ~/.ssh/id_ed25519 \
  --pdf
```

The post-remediation assessment validates the effective SSH configuration.

---

## Validation and Testing

Run the automated tests:

```bash
pytest
```

Run static analysis:

```bash
ruff check .
```

The project is designed so security logic can be independently tested without making configuration changes to the target.

---

## Security Design

SSHGuardLab follows several defensive design principles:

**Read-only by default** — the scanner audits the target without modifying its SSH configuration.

**Effective configuration validation** — security decisions are based on the effective `sshd` configuration.

**Explicit trust** — SSH host-key verification remains enabled.

**No credential storage** — passwords and SSH private keys are not embedded in generated reports.

**Controlled remediation** — configuration changes are separated from the scanner and performed through Ansible.

**Validate before reload** — SSH configuration changes are validated with `sshd -t` before being applied.

**Evidence integrity** — generated reports include a SHA-256 digest.

**Local environment isolation** — private inventories, generated reports, virtual environments, keys, and local artifacts are excluded from version control.

---

## Important Security Notice

SSHGuardLab is intended only for systems that you own or are explicitly authorized to assess.

Do not use this project against systems without permission.

SSH hardening changes can affect remote access. Always test changes in a controlled environment and maintain a recovery path before modifying production SSH configurations.

---

## Roadmap

Planned areas of development include:

- Additional SSH authentication checks
- Cryptographic configuration analysis
- SSH exposure checks
- File and permission validation
- Logging and auditing checks
- Expanded automated tests
- Before/after remediation comparison
- Additional evidence-reporting capabilities
- CI validation

---

## Author

**Diniz Rodrigues Martins**

Cybersecurity • Cloud • Infrastructure • Security Automation

GitHub: [martins83br](https://github.com/martins83br)

---

## License

This project is licensed under the MIT License.

See [LICENSE](LICENSE) for details.
