# SOC Automation and SOAR Pipeline

## Overview

A custom Python-based SOC automation pipeline
developed and validated in a Wazuh laboratory.

## Workflow

Wazuh Alert
-> Normalization and Enrichment
-> Case Creation
-> Evidence Packaging
-> Event Correlation
-> Incident Creation
-> Automated Triage
-> Analyst Review

## Components

| Component | Purpose |
|---|---|
| custom-soc-pipeline.py | Alert normalization and evidence packaging |
| custom-soc-correlator.py | Multi-event correlation |
| custom-soc-triage.py | Severity-based decision policy |
| custom-soc-orchestrator.py | End-to-end workflow orchestration |
| triage-policy.json | Configurable triage policy |

## Validated Correlation Scenario

Wazuh rules 100110, 100120 and 100122:

1. Repeated authentication failures.
2. Successful authentication after failures.
3. Subsequent SMB share access.

Correlation gates include endpoint, account,
source IP, event sequence, time windows and Logon ID.

### Negative Tests

- Different source IP: not correlated.
- Different Logon ID: not correlated.
- Time window exceeded: not correlated.

## Automated Triage Policy

| Severity | Priority | Decision | Action Mode |
|---|---|---|---|
| Critical | P1 | Escalate | Human Approval Required |
| High | P2 | Investigate | Analyst Review |
| Medium | P3 | Monitor | Analyst Review |
| Low | P4 | Log | No Action |

## Security and Reliability

- Raw evidence preserved separately from normalized cases.
- Evidence provenance and SHA-256 manifests.
- Deterministic case identifiers.
- Idempotent processing and collision protection.
- Restricted filesystem permissions.
- Safe handling of unknown severity.
- Human approval for sensitive response decisions.

## Validation Results

| Test | Result |
|---|---|
| Python compilation | 4/4 PASS |
| End-to-end orchestration | PASS |
| Negative correlation tests | PASS |
| Release recovery integrity | 7/7 PASS |
| Recovered runtime file comparison | 5/5 PASS |
| Portfolio file integrity | 8/8 PASS |

## Release Artifacts

- [Alert Pipeline](custom-soc-pipeline.py)
- [Correlator](custom-soc-correlator.py)
- [Triage Engine](custom-soc-triage.py)
- [Orchestrator](custom-soc-orchestrator.py)
- [Triage Policy](triage-policy.json)
- [Integrity Manifest](SHA256SUMS)
- [Release Information](RELEASE.txt)
- [Recovery Runbook](RECOVERY.txt)

## Scope and Limitations

This release was validated in a controlled Wazuh lab.

The original PRODUCTION_VALIDATED release label
refers to operational validation within the laboratory,
not an enterprise production deployment.

The pipeline is a custom SOAR-style implementation,
not a commercial SOAR platform.

It does not implement autonomous destructive
incident response.

Original incident evidence and private telemetry
are excluded from this public repository.

## Demonstrated Skills

- SOC workflow automation
- Python scripting and orchestration
- Multi-event correlation
- Evidence handling
- Incident prioritization
- Safe response decisioning
- Integrity and recovery validation
- Human-in-the-loop security operations
