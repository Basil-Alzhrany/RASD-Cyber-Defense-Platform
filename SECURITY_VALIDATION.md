# RASD - Security Validation

Validation date: 2026-12-26
Environment: Ubuntu / VMware

| Security Module | Passed | Status |
|---|---:|---|
| Multi-Factor Authentication | 9/9 | PASS |
| Role-Based Access Control | 19/19 | PASS |
| Password Recovery | 8/8 | PASS |
| Administrator Bootstrap | 2/2 | PASS |
| Total | 38/38 | PASS |

Manual validation:
- Successful login with valid OTP.
- Rejected login with invalid OTP.
- Security audit log verification.
- System clock synchronization.

All reported checks passed in the laboratory.
Results do not constitute a full security audit.

## Version 1.0.0 - Final Laboratory Validation

Date: 2026-12-27

| Validation | Result |
|---|---|
| Administrator bootstrap | 2/2 PASS |
| Role-based access control | 19/19 PASS |
| Password recovery | 8/8 PASS |
| Multi-factor authentication | 9/9 PASS |
| Total automated checks | 38/38 PASS |
| Web and collector services | PASS |
| Local login HTTP response | 200 |
| Published demo assets | 7/7 matched |
| Python dependency consistency | PASS |
| HQ-to-branch ICMP connectivity | 5/5 replies |
| Branch-to-HQ ICMP blocking | 5/5 blocked |
| IDS alerts | 5 |
| Firewall records | 5 |
| Correlated events | 5/5 |
| Aggregated incidents | 1 |
| Mean matched timestamp difference | 0.580 ms |
| JSON and CSV incident verification | PASS |
| Exported evidence SHA-256 verification | PASS |

The live experiment used the authorized GNS3 laboratory.
The measured timestamp difference is not end-to-end
detection latency. These results describe one controlled
scenario and do not establish general detection accuracy.

Raw evidence is retained locally outside version control.
The public demo contains synthetic data only.
Browser printing exports the current view, rather than
a dedicated incident PDF report.

This validation is not an independent security audit
or a production readiness certification.
