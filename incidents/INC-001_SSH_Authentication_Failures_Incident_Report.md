# INC-001 — SSH Authentication Failures

## SOC Investigation Lab — Stage 5.3.3 Incident Report

### 1. Case Metadata

| Field | Value |
|---|---|
| Incident ID | INC-001 |
| Title | SSH Authentication Failures |
| Date | 14 August 2026 |
| Target asset | `WIN-ENDPOINT-01` |
| Target IP | `192.168.x.x [LAB-IP-01]` |
| Source asset | `Kali_SOC` |
| Source IP | `192.168.x.x [LAB-IP-02]` |
| Service | OpenSSH Server / TCP 22 |
| Wazuh agent | `001 / WIN-ENDPOINT-01` |
| Severity | **Low** |
| Confidence | **High** |
| Final disposition | **True Positive — Authorized laboratory simulation** |
| Status | **Closed** |

---

## 2. Executive Summary

Three controlled SSH password failures were generated from `Kali_SOC` against the Windows 10 endpoint `WIN-ENDPOINT-01`. The activity was independently observed in the OpenSSH operational log, Windows Security auditing, Sysmon network telemetry, and Wazuh.

The three failed authentication attempts occurred at approximately `15:49:27`, `15:49:30`, and `15:49:32` local time. Windows Security Event ID `4625` showed Logon Type `8`, user `LAB-USER-01`, status `0xc000006d`, substatus `0xc000006a`, and process `sshd.exe`. Event ID `4776` corroborated failed credential validation. OpenSSH Event ID `4` provided protocol-specific evidence including source IP `192.168.x.x [LAB-IP-02]`.

No successful SSH authentication or follow-on execution was observed. The activity was authorized and performed as part of the SOC Investigation Lab.

---

## 3. Detection and Triage

### Wazuh alerts

```text
Security 4625
Rule ID: 60122
Level:   5
Description: Logon Failure - Unknown user or bad password

Security 4776
Rule ID: 60104
Level:   5
Description: Windows audit failure event
```

### Initial analyst questions

1. Was TCP/22 reachable?
2. Were the failures produced by OpenSSH or another authentication path?
3. What source initiated the attempts?
4. Was the same account targeted repeatedly?
5. Was any authentication successful?
6. Was there follow-on activity after the failures?

---

## 4. Incident Timeline

```text
15:47:56
INC-001 SSH FAILURES START

~15:48:59
Kali_SOC confirms TCP/22 reachable on 192.168.x.x [LAB-IP-01]

15:49:27
Failed SSH password attempt #1
OpenSSH Event 4
Security 4625
Security 4776

15:49:30
Failed SSH password attempt #2
OpenSSH Event 4
Security 4625
Security 4776

15:49:32
Failed SSH password attempt #3
OpenSSH Event 4
Security 4625
Security 4776

15:52:35
INC-001 SSH FAILURES END
Duration: 278.58 sec
```

---

## 5. Key Evidence

### Windows Security 4625

```text
TargetUserName: LAB-USER-01
LogonType:      8
Status:         0xc000006d
SubStatus:      0xc000006a
ProcessName:    C:\Windows\System32\OpenSSH\sshd.exe
LogonProcess:   Advapi
AuthPackage:    Negotiate
```

Interpretation:

- `0xc000006d` — logon failure;
- `0xc000006a` — bad password;
- `sshd.exe` ties the Windows authentication failure to OpenSSH.

### OpenSSH/Operational Event 4

Representative message:

```text
sshd: Failed password for LAB-USER-01 from 192.168.x.x [LAB-IP-02] <source-port> ssh2
```

This is the strongest protocol-specific evidence because it identifies:

- SSH server process;
- target username;
- source IP;
- source port;
- failed-password outcome.

### Sysmon Event ID 3

Observed network path:

```text
192.168.x.x [LAB-IP-02] → 192.168.x.x [LAB-IP-01]:22
Image: C:\Windows\System32\OpenSSH\sshd.exe
Initiated: false
```

Sysmon confirms the inbound network connection but does not by itself prove the password result.

---

## 6. Correlation

```text
Kali_SOC
192.168.x.x [LAB-IP-02]
      ↓ TCP/22
Sysmon 3
      ↓
sshd.exe
      ↓
OpenSSH Event 4
Failed password for LAB-USER-01
      ↓
Security 4625
Status 0xc000006d
SubStatus 0xc000006a
      ↓
Security 4776
Credential validation failed
      ↓
Wazuh 60122 / 60104
```

The same source, username, service, and narrow time window are consistent across the independent telemetry sources.

---

## 7. Analysis

The evidence supports a controlled password-guessing pattern against an exposed SSH service. Only three password attempts were generated, so the event volume is intentionally below what would normally be considered a brute-force campaign.

No evidence showed:

- successful SSH authentication;
- interactive remote shell creation;
- post-authentication command execution;
- persistence;
- privilege escalation;
- lateral movement.

Therefore the event is classified as a **true positive detection of failed SSH authentication**, but not a compromise.

---

## 8. MITRE ATT&CK Mapping — Analyst Assessment

| Technique | Mapping | Basis |
|---|---|---|
| `T1110.001` | Password Guessing | Repeated controlled password attempts against the same account |

This mapping is an analyst interpretation of the observed behavior. No successful use of SSH as a remote execution service was established.

---

## 9. Severity Assessment

**Severity: Low**

Rationale:

- only three failed attempts;
- known lab source;
- no successful login;
- no follow-on behavior;
- no impact to availability or confidentiality.

In an uncontrolled production environment, repeated failures from an unknown source would warrant escalation based on rate, source reputation, account sensitivity, and whether successful authentication followed.

---

## 10. Containment and Recovery

After evidence collection:

```text
sshd → Stopped / Manual
TCP/22 listener → absent
```

Wazuh health was verified:

```text
Agent 001 Active
Agent 001 synchronized
wazuh-manager active
wazuh-indexer active
wazuh-dashboard active
filebeat active
```

No malicious artifact required removal.

---

## 11. Detection Gaps / Observations

1. Authentication outcome required correlation across OpenSSH and Windows Security rather than network telemetry alone.
2. A simple TCP/22 connectivity test produced OpenSSH connection-close telemetry but was not an authentication failure.
3. Event counts alone were insufficient; source, process, username, and timestamp were required for attribution.

---

## 12. Recommendations

- If SSH is retained as a management channel, restrict inbound firewall scope to intended management sources.
- Prefer key-based authentication where operationally feasible.
- Alert on repeated `4625` / OpenSSH failed-password events from the same source or against the same account.
- Correlate a burst of failures followed by a successful login as a higher-priority pattern.
- Keep OpenSSH operational logging and Security auditing available for incident reconstruction.

---

## 13. Final Disposition

```text
Detection:        Valid
Activity:         Authorized SOC lab simulation
Compromise:       Not observed
Containment:      Completed
Recovery:         Completed
Sensor health:    Verified
Case status:      CLOSED
```




