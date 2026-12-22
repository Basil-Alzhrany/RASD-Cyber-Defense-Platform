# RASD | رصد

Enterprise Cyber Defense Platform

## Overview

RASD is a cybersecurity research platform designed to
monitor network security events, correlate firewall
and IDS alerts, investigate incidents, and preserve
security evidence in an enterprise laboratory environment.

## Version 0.2.0 - Authentication & Access Control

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
```

## Security and Deployment Scope

RASD is currently a local research prototype.
Archive mode displays recorded laboratory evidence,
not necessarily real-time network activity.

Production deployment requires further security review,
HTTPS, a production WSGI server, and operational controls.
Email recovery and MFA are planned future enhancements.

Keep authentication databases, recovery codes,
session keys, and private logs outside version control.
