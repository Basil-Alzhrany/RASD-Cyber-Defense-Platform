# RASD | رصد

Enterprise Cyber Defense Platform

## Overview

RASD is a cybersecurity research platform designed to
monitor network security events, correlate firewall
and IDS alerts, investigate incidents, and preserve
security evidence in an enterprise laboratory environment.

## Version 1.0.0 - Laboratory Release

- Secure authentication with scrypt password hashing.
- Role-based access control (Administrator / Analyst).
- Account and IP-based login rate limiting.
- Temporary account lockout after five failed attempts.
- Single-use password recovery codes.
- Session revocation after password reset or account disabling.
- Administrator-only user management and audit logs.
- CSRF protection and authenticated API endpoints.
- Branded three-second welcome screen.
- Unified authenticated application entrypoint.
- TOTP multi-factor authentication with encrypted secrets.
- OTP replay prevention and secure MFA enrollment.
- Live monitoring with Suricata and firewall evidence.
- Event correlation and incident investigation.
- JSON and CSV evidence export.
- Arabic and English dashboard.
- Isolated public demonstration with synthetic data.

## Public Demo

[Open RASD Public Demo](https://basil-alzhrany.github.io/RASD-Public-Demo/)

The public demo uses synthetic data and is separate
from the authenticated laboratory platform.

## Installation

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python init_admin.py admin
```

Choose a private administrator password when prompted.
No default password is provided.

## Running RASD

```bash
.venv/bin/python app.py
```

Open http://127.0.0.1:8080/login in your browser.

For live monitoring, start the existing GNS3 laboratory
and ensure rasd-web and rasd-collector are running.
Archive mode remains available when the laboratory is offline.

Do not start a second web instance if the service is active.
Keep the system clock synchronized for TOTP authentication.

## Password Recovery

An authorized local system operator can issue a
recovery code:

```bash
.venv/bin/python issue_reset.py analyst01
```

Deliver the code privately to the verified account owner.
The code expires after 15 minutes and can only be used once.

## Automated Tests

```bash
.venv/bin/python test_bootstrap.py
.venv/bin/python test_recovery.py
.venv/bin/python test_rbac.py
.venv/bin/python test_mfa.py
```

38/38 automated checks passed on 2026-12-27.
See [Security Validation](SECURITY_VALIDATION.md).

## Security and Deployment Scope

RASD is currently a local research prototype.
Archive mode displays recorded laboratory evidence,
not necessarily real-time network activity.

Production deployment requires further security review,
HTTPS, a production WSGI server, and operational controls.
MFA is implemented. Email recovery and public visitor
analytics remain future enhancements.

The release is validated for laboratory use only.
Independent security review and load testing remain pending.

Keep authentication databases, recovery codes,
session keys, MFA encryption keys, and private logs outside version control.
