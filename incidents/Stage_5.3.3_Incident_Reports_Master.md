# Stage 5.3.3 — Incident Reports Master

## SOC Investigation Lab

**Scope:** INC-001, INC-002, INC-003  
**Status:** COMPLETED

---

# 1. Purpose

Stage 5.3.3 converts the raw technical investigation work from Stage 5 into analyst-style incident reports suitable for:

- SOC case documentation;
- portfolio evidence;
- interview discussion;
- incident-response practice;
- later Stage 5 master consolidation.

The individual reports use the evidence and timelines established in:

```text
Stage 5.3.1 — Unified Incident Timeline
Stage 5.3.2 — Evidence Matrix
```

---

# 2. Completed Reports

## INC-001 — SSH Authentication Failures

```text
Severity:          Low
Confidence:        High
Disposition:       True Positive — Authorized laboratory simulation
Primary evidence:  OpenSSH Event 4, Security 4625/4776, Sysmon 3
Wazuh:             Rules 60122 / 60104
Key lesson:        protocol + authentication + network correlation
```

## INC-002 — SMB Authentication and Share Access

```text
Severity:          Medium
Confidence:        High
Disposition:       True Positive — Authorized laboratory simulation
Primary evidence:  Security 4625/4776/4624/5140/5145, Sysmon 11
Wazuh:             Rules 60122 / 60104 / 92657 / 67017
Key lesson:        session correlation with LogonId and validation of SIEM wording
Main gap:          5145 excluded from Wazuh Security collection query
```

## INC-003 — Suspicious PowerShell and Scheduled Task Persistence

```text
Severity:          High
Confidence:        High
Disposition:       True Positive — Authorized laboratory simulation
Primary evidence:  4104, 4688, Sysmon 1/11/22, TaskScheduler Operational
Wazuh:             Rules 91815 / 91816 / 67027 / 67014
Key lesson:        multi-source process/persistence correlation
Main gaps:         some Sysmon/TaskScheduler events did not become alerts;
                   raw unmatched-event verification unavailable with logall_json=no
```

---

# 3. Severity Progression

```text
INC-001  Low
   │
   └─ failed remote authentication only

INC-002  Medium
   │
   └─ failed authentication followed by successful remote share/file access

INC-003  High
   │
   └─ PowerShell discovery + process/file activity + persistence + autonomous execution
```

Severity reflects the observed behavior pattern, while all three cases were authorized lab simulations with no real business impact.

---

# 4. Common Report Structure

Each case report contains:

1. Case Metadata
2. Executive Summary
3. Detection and Triage
4. Incident Timeline
5. Key Evidence
6. Cross-source Correlation
7. Analyst Assessment
8. MITRE ATT&CK Mapping — Analyst Assessment
9. Severity Assessment
10. Containment and Recovery
11. Detection / Visibility Gaps
12. Recommendations
13. Final Disposition

---

# 5. Reporting Principles Applied

## Evidence before alert wording

Endpoint evidence takes precedence when a generic SIEM rule description is ambiguous.

Example:

```text
INC-002 Wazuh successful remote logon wording
        ↓
validated against:
LogonType 3 + NtLmSsp + NTLM + 5140
        ↓
SMB session confirmed
```

## Correlation before event counts

High event volume alone is not evidence of malicious activity.

Useful correlation keys included:

```text
timestamp
source IP
username
LogonId
PID
ProcessGuid
parent process
command line
filename
task name
agent.id
```

## Visibility gaps are explicitly classified

The reports distinguish:

```text
collection gap
alert/ruleset gap
raw-evidence limitation
interpretation gap
```

## Cleanup is part of incident response

Each case includes evidence that:

- temporary artifacts were removed;
- temporary services/auditing were restored where applicable;
- Wazuh agents remained healthy;
- core Wazuh services remained active.

---

# 6. Stage 5.3.3 Deliverables

```text
INC-001_SSH_Authentication_Failures_Incident_Report.md
INC-002_SMB_Authentication_and_Share_Access_Incident_Report.md
INC-003_Suspicious_PowerShell_Incident_Report.md
Stage_5.3.3_Incident_Reports_Master.md
```

---

# 7. Completion

```text
Stage 5.3.1 — Unified Incident Timeline   COMPLETED
Stage 5.3.2 — Evidence Matrix             COMPLETED
Stage 5.3.3 — Incident Reports            COMPLETED

Next:
Stage 5.3.4 — Final Lessons Learned / Stage 5 Capstone Consolidation
```




