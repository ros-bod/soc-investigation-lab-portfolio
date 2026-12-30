# INC-002 — SMB Authentication and Share Access

## SOC Investigation Lab — Stage 5.3.3 Incident Report

### 1. Case Metadata

| Field | Value |
|---|---|
| Incident ID | INC-002 |
| Title | SMB Authentication and Share Access |
| Failed-auth date | 14 August 2026 |
| Successful-access date | 15 August 2026 |
| Target asset | `WIN-ENDPOINT-01` |
| Target IP | `192.168.x.x [LAB-IP-01]` |
| Source asset | `KALI-SOC` |
| Source IP | `192.168.x.x [LAB-IP-02]` |
| Service | SMB / TCP 445 |
| Wazuh agent | `001 / WIN-ENDPOINT-01` |
| Severity | **Medium** |
| Confidence | **High** |
| Final disposition | **True Positive — Authorized laboratory simulation** |
| Status | **Closed** |

---

## 2. Executive Summary

INC-002 tested both failed and successful SMB authentication against `WIN-ENDPOINT-01`, followed by controlled access to a temporary SMB share and file operations.

The failed-authentication phase generated three `NT_STATUS_LOGON_FAILURE` results from `KALI-SOC`. Windows Security Event IDs `4625` and `4776` identified user `LAB-USER-01`, workstation `KALI-SOC`, Logon Type `3`, NTLM authentication, source IP `192.168.x.x [LAB-IP-02]`, status `0xc000006d`, and substatus `0xc000006a`.

The successful phase used a temporary share named `INC002`. Security Event ID `4624` established a successful network logon with Logon ID `0x3209f02`. Event ID `5140` confirmed access to `\\*\INC002`, while Event ID `5145` documented detailed file/share operations, including the upload of `INC002-SMB-MARKER.txt` and access to `INC2_SHARE_SMB.txt`. Sysmon Event ID `11` independently confirmed creation of the uploaded marker file.

Wazuh successfully alerted on the authentication events, the successful remote logon, and share-level access. Detailed File Share Event ID `5145` was generated locally but was excluded by the active Security eventchannel query, creating a documented SIEM visibility gap.

---

## 3. Detection and Triage

### Failed-auth Wazuh alerts

```text
4625 → Rule 60122 / Level 5
Logon Failure - Unknown user or bad password

4776 → Rule 60104 / Level 5
Windows audit failure event
```

### Successful-access Wazuh alerts

```text
4624 → Rule 92657 / Level 6
Successful Remote Logon Detected

5140 → Rule 67017 / Level 3
A network share was accessed.
```

### Analyst validation

The generic Wazuh rule text around the successful remote logon was not accepted as protocol attribution. Endpoint fields showed:

```text
LogonType:     3
LogonProcess:  NtLmSsp
AuthPackage:   NTLM
Workstation:   KALI-SOC
Source IP:     192.168.x.x [LAB-IP-02]
Share access:  \\*\INC002
```

This establishes SMB/NTLM activity rather than RDP.

---

## 4. Incident Timeline

### Failed-authentication phase — 14 August 2026

```text
20:08:11
INC-002 SMB AUTHENTICATION START

20:09:45
SMB authentication failure #1

20:09:50
SMB authentication failure #2

20:09:55
SMB authentication failure #3

20:10:36
Failed-auth phase end
Duration: 145.05 sec
```

### Successful-access phase — 15 August 2026

```text
16:18:20
INC-002 SUCCESSFUL SMB PHASE START

16:21:00
Successful SMB authentication
Security 4624 / 4776
LogonId 0x3209f02

16:21:00
Security 5140
Share \\*\INC002

16:21:25
Security 5145
Directory/share enumeration

16:22:47
Security 5145
Failed remote path operation
tmp\INC002-SMB-MARKER.txt

16:24:08
Security 5145
Successful marker upload
INC002-SMB-MARKER.txt

16:24:08
Sysmon 11
INC002-SMB-MARKER.txt created locally

16:24:18
Security 5145
Subsequent directory listing

16:25:02
Security 5145
Read/download of INC2_SHARE_SMB.txt

16:28:22
Successful SMB phase end
Duration: 601.97 sec
```

---

## 5. Key Evidence

### Failed authentication — Security 4625

```text
TargetUser:     LAB-USER-01
TargetDomain:   WORKGROUP
LogonType:      3
Status:         0xc000006d
SubStatus:      0xc000006a
Workstation:    KALI-SOC
IpAddress:      192.168.x.x [LAB-IP-02]
LogonProcess:   NtLmSsp
AuthPackage:    NTLM
```

### Successful network logon — Security 4624

```text
User:          LAB-USER-01
Workstation:   KALI-SOC
IpAddress:     192.168.x.x [LAB-IP-02]
IpPort:        60014
LogonType:     3
LogonId:       0x3209f02
LogonProcess:  NtLmSsp
AuthPackage:   NTLM
```

### Share access — Security 5140

```text
ShareName:  \\*\INC002
LogonId:    0x3209f02
IpAddress:  192.168.x.x [LAB-IP-02]
IpPort:     60014
```

### Detailed share/file access — Security 5145

Observed relative targets included:

```text
\
tmp\INC002-SMB-MARKER.txt
INC002-SMB-MARKER.txt
INC2_SHARE_SMB.txt
```

### Sysmon 11

```text
TargetFilename:
C:\Users\LAB-USER-01\Downloads\INC002_SHARE\INC002-SMB-MARKER.txt
```

This independently confirms the physical file creation corresponding to the SMB upload.

---

## 6. Correlation

```text
KALI-SOC / smbclient
        ↓
192.168.x.x [LAB-IP-02] → 192.168.x.x [LAB-IP-01]:445
        ↓
Security 4624
LogonType 3 / NTLM
LogonId 0x3209f02
        ↓
Security 5140
\\*\INC002
        ↓
Security 5145
specific path/file operations
        ↓
Sysmon 11
INC002-SMB-MARKER.txt created
```

The Logon ID `0x3209f02` provides a strong session-level link between successful authentication and share access.

---

## 7. Analysis

The incident demonstrates two distinct stages:

1. repeated failed NTLM authentication;
2. later successful use of a valid account to access an SMB share and perform file operations.

The successful session was authorized and used a temporary lab share. No evidence showed unauthorized access outside the defined scope.

The Wazuh alert for the successful remote logon required analyst validation because generic rule wording suggested scenarios such as RDP or pass-the-hash. The endpoint data clearly showed SMB/NTLM.

---

## 8. MITRE ATT&CK Mapping — Analyst Assessment

| Technique | Mapping | Basis |
|---|---|---|
| `T1110.001` | Password Guessing | Controlled repeated failed password attempts |
| `T1078` | Valid Accounts | Successful authenticated use of the `LAB-USER-01` account |
| `T1021.002` | SMB/Windows Admin Shares | Behavioral fit for remote SMB service/share access; the controlled share itself was not an administrative share |

These are analyst mappings based on the observed behavior, not labels supplied by the source telemetry.

---

## 9. Severity Assessment

**Severity: Medium**

Rationale:

- repeated authentication failures were followed by successful remote authentication;
- a network share was accessed;
- files were uploaded/read;
- the source was known and authorized;
- no unauthorized persistence or privilege escalation occurred.

In production, the sequence `failed attempts → successful logon → share/file access` would warrant higher priority if the source were unknown or the account/share were sensitive.

---

## 10. Containment and Recovery

After evidence collection:

```text
INC002 SMB share removed
INC002_SHARE directory removed
File Share auditing → No Auditing
Detailed File Share auditing → No Auditing
sshd → Stopped / Manual
```

Wazuh health:

```text
Agent 001 Active
Agent 001 synchronized
all Wazuh core services active
```

---

## 11. Detection Gaps

### Security Event ID 5145

```text
Local generation: YES
Wazuh alert:      NO
Cause:            Event ID excluded by active Security eventchannel query
Classification:   Collection / visibility gap
```

This is a true collection gap, not merely a rule-matching gap.

### Generic successful-logon rule wording

Wazuh Rule `92657` was useful for detection but insufficient for protocol attribution. The analyst had to inspect:

- Logon Type;
- authentication package;
- workstation;
- source IP;
- share events.

---

## 12. Recommendations

- Add Security Event ID `5145` to the Wazuh collection policy when detailed SMB/file investigation is required.
- Consider a custom correlation rule for:
  `4625 burst → 4624 LogonType 3 → 5140/5145`.
- Keep share access auditing scoped so that useful visibility does not create excessive noise.
- Review SMB signing policy and require signing where compatible with the environment.
- Minimize unnecessary SMB shares and permissions.
- Tune successful-remote-logon rules so SMB sessions are not misclassified as RDP without supporting evidence.

---

## 13. Final Disposition

```text
Detection:        Valid
Activity:         Authorized SOC lab simulation
Authentication:   Failed attempts + successful NTLM logon confirmed
Share access:     Confirmed
File operations:  Confirmed
Compromise:       Not applicable / no unauthorized activity
Cleanup:          Completed
Sensor health:    Verified
Case status:      CLOSED
```




