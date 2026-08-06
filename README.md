# Security Audits Portfolio

OWASP-aligned security assessments performed on applications from my [MERN Portfolio](https://github.com/auricodes/mern-portfolio) — real production-style code, audited for vulnerabilities as part of my transition into AppSec.

Each folder here corresponds to one project audited, and contains the full writeup (vulnerabilities found, exploitation details, remediation applied) plus supporting screenshots.

## Audits

| Project | Status | Critical Findings |
|---|---|---|
| [Task Manager](./task-manager/AUDIT.md) | In progress | Missing ownership check on PUT route (fixed) |

## Methodology

Audits follow OWASP Top 10 guidelines, covering broken access control, injection, and security misconfiguration. Each finding includes severity, proof of concept, and the applied fix.