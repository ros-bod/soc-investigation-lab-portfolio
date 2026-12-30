# Stage 5.3.2 — Evidence Matrix

## SOC Investigation Lab

**Scope:** INC-001, INC-002, INC-003  
**Purpose:** consolidate the evidence collected during Stage 5 into a source-oriented matrix showing what each artifact proves, how it correlates with other telemetry, whether it was visible in Wazuh, and what limitations apply.

---

# 1. Evidence Interpretation Model

For this laboratory, evidence is classified as:

- **Primary** — directly proves the tested action or security-relevant event.
- **Corroborating** — independently confirms another source using matching time, user, process, PID, IP address, port, filename, or task name.
- **Contextual** — helps establish environment, service state, transport, or incident boundaries but does not by itself prove the incident action.

A Wazuh alert is treated as **derived evidence** from an underlying endpoint event.  
The alert description is not treated as ground truth if endpoint telemetry provides more precise context.

---

# 2. INC-001 — SSH Authentication Failures

| Evidence Source | Event / Artifact | Key Fields / Values | Correlation Key | Wazuh Visibility | Evidentiary Value | Notes / Limitations |
|---|---|---|---|---|---|---|
| Kali_SOC | `ssh` failed authentication sequence | Source `192.168.x.x [LAB-IP-02]`; target `192.168.x.x [LAB-IP-01]`; user `LAB-USER-01`; three failed password attempts | source IP + target IP + TCP/22 + username + time | N/A | **Primary** | Direct test-source proof of the activity |
| Kali_SOC | `nc -vz` / `nc -nvz 192.168.x.x [LAB-IP-01] 22` | TCP/22 open | target IP + port | N/A | Contextual | Proves service reachability, not authentication failure |
| Windows Security | **4625** — failed logon | `TargetUserName=LAB-USER-01`; `LogonType=8`; `Status=0xc000006d`; `SubStatus=0xc000006a`; process `sshd.exe`; `LogonProcess=Advapi`; `AuthPackage=Negotiate` | username + timestamps + process | **Yes** — Rule `60122`, Level 5 | **Primary** | Strong Windows-native authentication evidence |
| Windows Security | **4776** — credential validation | User `LAB-USER-01`; failed status `0xc000006a` | username + timestamps | **Yes** — Rule `60104`, Level 5 | Corroborating | Supports credential-validation failure |
| OpenSSH/Operational | Event ID **4** | `Failed password for LAB-USER-01 from 192.168.x.x [LAB-IP-02] ... ssh2`; connection-close records | username + source IP + source port + time | Not used as primary Wazuh alert evidence | **Primary** | Most protocol-specific SSH evidence |
| Sysmon/Operational | **3** — Network Connection | `sshd.exe`; source `192.168.x.x [LAB-IP-02]`; destination `192.168.x.x [LAB-IP-01]:22`; inbound (`Initiated=false`) | source/destination IP + port + process + timestamp | Not used as primary alert evidence | Corroborating | Confirms network path to `sshd.exe`, not password outcome |
| Wazuh Agent 001 | Agent state | `WIN-ENDPOINT-01`; Active; synchronized | agent ID `001` | Yes | Contextual | Confirms sensor health during/after investigation |
| Windows service state | `sshd` | Running during test; later `Stopped / Manual` | host + service | N/A | Contextual | Confirms attack surface existed during test and was removed afterward |

### INC-001 Core Correlation

```text
Kali_SOC 192.168.x.x [LAB-IP-02]
        ↓ TCP/22
Sysmon 3 → sshd.exe
        ↓
OpenSSH Event 4 → failed password
        ↓
Security 4625 / 4776
        ↓
Wazuh 60122 / 60104
```

**INC-001 evidence sufficiency:** HIGH

---

# 3. INC-002 — SMB Authentication and Share Access

## 3.1 Failed Authentication Phase

| Evidence Source | Event / Artifact | Key Fields / Values | Correlation Key | Wazuh Visibility | Evidentiary Value | Notes / Limitations |
|---|---|---|---|---|---|---|
| Kali_SOC | `smbclient` failed logons | Target `192.168.x.x [LAB-IP-01]`; user `LAB-USER-01`; repeated `NT_STATUS_LOGON_FAILURE` | source + target + user + attempt times | N/A | **Primary** | Direct source-side proof |
| Windows Security | **4625** | `TargetUser=LAB-USER-01`; `LogonType=3`; `Status=0xc000006d`; `SubStatus=0xc000006a`; `Workstation=KALI-SOC`; `IpAddress=192.168.x.x [LAB-IP-02]`; `LogonProcess=NtLmSsp`; `AuthPackage=NTLM` | user + workstation + source IP + time | **Yes** — Rule `60122`, Level 5 | **Primary** | Strong authentication-failure evidence |
| Windows Security | **4776** | User `LAB-USER-01`; workstation `KALI-SOC`; failed credential validation | username + workstation + timestamp | **Yes** — Rule `60104`, Level 5 | Corroborating | Confirms NTLM credential validation failure |
| Sysmon/Operational | **3** | TCP connections from `192.168.x.x [LAB-IP-02]` to `192.168.x.x [LAB-IP-01]:445` | source/destination IP + TCP/445 + time | Not used as primary alert evidence | Corroborating | Confirms SMB transport path |

### Failed Authentication Correlation

```text
Kali smbclient
     ↓
192.168.x.x [LAB-IP-02] → 192.168.x.x [LAB-IP-01]:445
     ↓
Sysmon 3
     ↓
Security 4625 + 4776
     ↓
Wazuh 60122 + 60104
```

---

## 3.2 Successful SMB Session and Share/File Access

| Evidence Source | Event / Artifact | Key Fields / Values | Correlation Key | Wazuh Visibility | Evidentiary Value | Notes / Limitations |
|---|---|---|---|---|---|---|
| Kali_SOC | Successful `smbclient` session | Share `INC002`; authenticated as `WIN-ENDPOINT-01\LAB-USER-01` | user + share name + source host | N/A | **Primary** | Direct source proof |
| Windows Security | **4624** | `User=LAB-USER-01`; `LogonType=3`; workstation `KALI-SOC`; `IpAddress=192.168.x.x [LAB-IP-02]`; `IpPort=60014`; `LogonId=0x3209f02`; `NtLmSsp`; `NTLM` | LogonId + user + source IP + time | **Yes** — Rule `92657`, Level 6 | **Primary** | Wazuh description was generic/misleading; endpoint fields prove SMB/NTLM |
| Windows Security | **4776** | Successful credential validation for `LAB-USER-01`, workstation `KALI-SOC` | user + workstation + time | Yes | Corroborating | Supports successful authentication |
| Windows Security | **5140** | Share `\\*\INC002`; source `192.168.x.x [LAB-IP-02]`; same logon session | `LogonId=0x3209f02` + source IP + share | **Yes** — Rule `67017`, Level 3 | **Primary** | Proves network share access |
| Windows Security | **5145** | Detailed share/file access; relative targets including `INC002-SMB-MARKER.txt` and `INC2_SHARE_SMB.txt` | LogonId + share + filename + source IP | **No** | **Primary locally** | Agent-side Security query excluded 5145, creating a Wazuh visibility gap |
| Sysmon/Operational | **11** | `C:\Users\LAB-USER-01\Downloads\INC002_SHARE\INC002-SMB-MARKER.txt` | filename + timestamp | Not observed as corresponding Wazuh alert | Corroborating | Independently confirms physical file creation |
| Kali_SOC | `put INC002-SMB-MARKER.txt` | Successful upload into SMB share | filename + share + time | N/A | **Primary** | Direct source-side upload evidence |
| Kali_SOC | `get INC2_SHARE_SMB.txt` | Successful retrieval/read | filename + share + time | N/A | **Primary** | Direct source-side read/download evidence |
| SMB share configuration | `INC002` | `C:\Users\LAB-USER-01\Downloads\INC002_SHARE` | share name + local path | N/A | Contextual | Establishes controlled test target |
| Audit policy | File Share / Detailed File Share | Temporarily `Success and Failure`, then restored to `No Auditing` | host + policy + incident window | N/A | Contextual | Explains why 5140/5145 existed during controlled phase |

### Successful SMB Correlation

```text
Kali authenticated SMB session
          ↓
Security 4624
LogonId 0x3209f02
          ↓
Security 5140
share \\*\INC002
          ↓
Security 5145
specific file/path operations
          ↓
Sysmon 11
INC002-SMB-MARKER.txt created
```

**INC-002 evidence sufficiency:** HIGH

**Important visibility gap:** `5145` existed locally but was excluded from the Wazuh Security collection query.

---

# 4. INC-003 — Suspicious PowerShell

## 4.1 Phase 1 — Discovery, DNS, File Creation, Child Process

| Evidence Source | Event / Artifact | Key Fields / Values | Correlation Key | Wazuh Visibility | Evidentiary Value | Notes / Limitations |
|---|---|---|---|---|---|---|
| PowerShell/Operational | **4104** | Marker `INC003-POWERSHELL-ACTIVITY` | marker + timestamp | Yes | **Primary** | Establishes incident PowerShell execution context |
| PowerShell/Operational | **4104** | `Get-NetTCPConnection -State Established` | command + time | Yes / related Rule `91815` activity | **Primary** | Script Block Logging also produced module-generated noise |
| PowerShell/Operational | **4104** | `Resolve-DnsName example.com` | command + time | Partially represented in Wazuh PowerShell alerts | **Primary** | Shows actual command text |
| Sysmon/Operational | **22** | `QueryName=example.com`; `Image=powershell.exe`; `ProcessId=7936` | DNS name + PID + image + time | **No matching alert** | Corroborating | Local event confirmed; no alert-level Wazuh representation |
| PowerShell/Operational | **4104** | `Set-Content ... INC003-PS-MARKER.txt`; environment variables | filename + command + timestamp | **Yes** — Rule `91816`, Level 4 | **Primary** | Strong payload/code evidence |
| Sysmon/Operational | **11** | `INC003-PS-MARKER.txt`; `Image=powershell.exe`; `PID=7936` | filename + PID + time | **No matching alert** | Corroborating | Proves physical file creation |
| Windows Security | **4688** | `cmd.exe`; `NewProcessId=0x678`; parent `powershell.exe`; command line contains `INC003-CMD-CHILD` | PID + parent + command line + time | **Yes** — Rule `67027`, Level 3 | **Primary** | Native Windows process-creation evidence |
| Sysmon/Operational | **1** | `cmd.exe`; `ProcessId=1656`; parent `powershell.exe`; ProcessGuid available | PID + parent + command line + time | Not primary alert evidence | Corroborating | `0x678 = 1656` confirms same process |
| Wazuh | Rule `91815` | `Powershell executing process discovery` | Event ID 4104 + Agent 002 | Yes | Derived | Alert description supports discovery interpretation |
| Wazuh | Rule `91816` | `Powershell script querying system environment variables` | Event ID 4104 + Agent 002 | Yes | Derived | Triggered by `$env:*` usage in script block |
| Wazuh | Rule `67027` | `A process was created.` | Event ID 4688 + Agent 002 | Yes | Derived | Confirms Security 4688 reached detection pipeline |

### Phase 1 PID Correlation

```text
Security 4688:
NewProcessId = 0x678

Sysmon 1:
ProcessId = 1656

0x678 hex = 1656 decimal
```

---

# 5. INC-003 — Phase 2 Scheduled Task Persistence

## 5.1 Registration

| Evidence Source | Event / Artifact | Key Fields / Values | Correlation Key | Wazuh Visibility | Evidentiary Value | Notes / Limitations |
|---|---|---|---|---|---|---|
| Scheduled Task artifact | `INC003-UpdateCheck` | State `Ready`; PowerShell 5.1 action; controlled description | task name + action | N/A | **Primary** | Proves persistence artifact exists |
| TaskScheduler/Operational | **106** / registration-related events | Task `\INC003-UpdateCheck`; user `LAB-USER` | task name + timestamp | **Yes** — Rule `67014`, Level 3 | **Primary** | Strong task-registration evidence |
| TaskScheduler/Operational | **140** | task updated/configured | task name + time | Seen among task-related Wazuh events | Corroborating | Supports configuration history |
| Wazuh | Rule `67014` | Task Scheduler registration alert | Agent 002 + Event ID 106 | Yes | Derived | Confirms registration reached SIEM ruleset |

---

## 5.2 Manual Scheduled Execution

| Evidence Source | Event / Artifact | Key Fields / Values | Correlation Key | Wazuh Visibility | Evidentiary Value | Notes / Limitations |
|---|---|---|---|---|---|---|
| TaskScheduler/Operational | **325** | task instance queued | task name + instance GUID | Local | Corroborating | Beginning of execution sequence |
| TaskScheduler/Operational | **129** | PowerShell action launched; **PID 6848** | task name + PID + instance GUID | Not consistently represented as alert | **Primary** | Bridges task to spawned process |
| TaskScheduler/Operational | **100 / 200 / 110** | task/action execution start | instance GUID + task name + action | Local | Corroborating | Builds execution sequence |
| TaskScheduler/Operational | **201** | action completed; return code `0` | task instance + return code | Local | **Primary** | Proves successful action completion |
| TaskScheduler/Operational | **102** | task instance completed | instance GUID + task name | Local | Corroborating | Confirms completion |
| Windows Security | **4688** | `powershell.exe`; PID `0x1ac0`; parent `svchost.exe`; command contains `INC003-TASK-MARKER` | PID + parent + command line | **Yes** — Rule `67027` | **Primary** | Native process evidence |
| Sysmon/Operational | **1** | `powershell.exe`; PID `6848`; parent `svchost.exe`; user `WIN-ENDPOINT-02\LAB-USER`; ProcessGuid | PID + parent + command line | Not primary alert evidence | Corroborating | `0x1ac0 = 6848` |
| PowerShell/Operational | **4104** | `Set-Content ... INC003-TASK-MARKER.txt` | payload + filename + time | Exact execution 4104 not consistently present as alert | **Primary locally** | Shows exact scheduled payload |
| Sysmon/Operational | **11** | marker file created by PowerShell PID `6848` | filename + PID + time | **No matching alert** | Corroborating | Confirms payload effect |
| File artifact | `INC003-TASK-MARKER.txt` | Content `INC003-SCHEDULED-TASK-EXECUTED`; CreationTime `17:33:30` | filename + timestamps | N/A | **Primary** | Physical effect of execution |

### Scheduled Process PID Correlation

```text
TaskScheduler 129  → PID 6848
Security 4688      → PID 0x1ac0
Sysmon 1           → PID 6848

0x1ac0 hex = 6848 decimal
```

---

## 5.3 Autonomous Re-execution

| Evidence Source | Event / Artifact | Key Fields / Values | Correlation Key | Wazuh Visibility | Evidentiary Value | Notes / Limitations |
|---|---|---|---|---|---|---|
| Scheduled Task state | `Get-ScheduledTaskInfo` | `LastRunTime=17:40:40`; `LastTaskResult=0` | task name + scheduled time | N/A | **Primary** | Confirms later successful run |
| File metadata | `INC003-TASK-MARKER.txt` | `CreationTime=17:33:30`; `LastWriteTime=17:40:40` | file + scheduled run time | N/A | **Primary** | Proves marker was rewritten on later run |
| Wazuh Security 4688 | later PowerShell process | command line contained task marker around scheduled trigger time | command line + time + parent | **Yes** — Rule `67027` | Corroborating | Supports autonomous trigger execution |
| Trigger configuration | Once / registration + ~10 min | expected next execution around `17:40:40` | trigger time + LastRunTime | N/A | Contextual | Explains why second execution occurred |

### Autonomous Persistence Correlation

```text
Task registered
      ↓
manual run ~17:33
      ↓
marker CreationTime = 17:33:30
      ↓
scheduled trigger
      ↓
LastRunTime = 17:40:40 / Result = 0
      ↓
marker LastWriteTime = 17:40:40
      ↓
later Wazuh 4688 for matching powershell.exe
```

**INC-003 evidence sufficiency:** HIGH

---

# 6. Wazuh Visibility Matrix

| Incident / Evidence | Endpoint Generated | Wazuh Alert Observed | Interpretation |
|---|---:|---:|---|
| INC-001 Security 4625 | ✔ | ✔ | Full alert visibility |
| INC-001 Security 4776 | ✔ | ✔ | Full alert visibility |
| INC-001 Sysmon 3 | ✔ | not primary evidence | Useful endpoint corroboration |
| INC-002 Security 4625 | ✔ | ✔ | Full alert visibility |
| INC-002 Security 4776 | ✔ | ✔ | Full alert visibility |
| INC-002 Security 4624 | ✔ | ✔ | Alert existed, but description required analyst validation |
| INC-002 Security 5140 | ✔ | ✔ | Share-level access visible |
| INC-002 Security 5145 | ✔ | ✘ | **Collection gap** — event excluded by agent Security query |
| INC-002 Sysmon 11 | ✔ | not confirmed as matching alert | Endpoint corroboration |
| INC-003 Security 4688 | ✔ | ✔ | Strong end-to-end visibility |
| INC-003 PowerShell 4104 | ✔ | ✔ / partial depending on script block | Strong but noisy source |
| INC-003 Sysmon 11 | ✔ | ✘ matching alert | Local event confirmed; no alert |
| INC-003 Sysmon 22 | ✔ | ✘ matching alert | Local event confirmed; no alert |
| INC-003 TaskScheduler 106 | ✔ | ✔ | Task registration detected |
| INC-003 detailed task execution events | ✔ | partial / not all as alerts | Endpoint has richer execution detail |

---

# 7. Detection / Collection / Interpretation Gaps

## Gap 1 — Security Event 5145

```text
Local generation: YES
Wazuh alert:      NO
Cause:            Event ID excluded by current Security eventchannel query
Classification:   Collection / visibility gap
```

This is different from an event that is collected but does not match a detection rule.

---

## Gap 2 — Sysmon 11 / 22 in INC-003

```text
Local generation: YES
Sysmon collector: confirmed running
Wazuh alert:      NO matching alert
Raw manager proof: unavailable
```

Manager configuration:

```xml
<logall>no</logall>
<logall_json>no</logall_json>
```

Correct classification:

```text
Alert-level visibility gap / insufficient manager-side raw evidence
```

It must **not** be called a transport failure based only on the absence of an alert.

---

## Gap 3 — Generic Wazuh Rule Descriptions

Example from INC-002:

```text
Successful Remote Logon Detected
possible pass-the-hash / possible RDP wording
```

Endpoint evidence showed:

```text
LogonType 3
NtLmSsp
NTLM
KALI-SOC
SMB share access
```

Therefore Wazuh descriptions are treated as **detection hypotheses**, not definitive protocol attribution.

---

## Gap 4 — PowerShell 4104 Noise

Script Block Logging recorded both:

- analyst/test commands;
- internal module implementation code.

Example:

```text
Get-NetTCPConnection
```

produced both the entered command and large internal PowerShell module script blocks.

Therefore effective 4104 analysis requires:

```text
incident window
marker
command
filename
PID/process
ScriptBlock ID
```

---

# 8. Analyst-Generated Evidence Contamination

Wazuh-side investigation commands such as:

```text
sudo jq ...
sudo grep ...
```

were themselves recorded by the monitored Wazuh host.

Observed pattern:

```text
Agent 000
USER=root
COMMAND=/usr/bin/jq -Rrc ...
```

Because the query text contained incident markers, broad `grep` searches could match newly generated analyst-side alerts.

Mitigation used:

```jq
.agent.id == "002"
```

Recommended filtering order:

```text
1. agent.id / host
2. channel / Event ID
3. timestamp window
4. user / PID / IP / port
5. marker / filename / command line
```

---

# 9. Cross-Incident Correlation Keys

| Correlation Key | INC-001 | INC-002 | INC-003 | Why It Matters |
|---|---:|---:|---:|---|
| Timestamp | ✔ | ✔ | ✔ | Establishes temporal relationship |
| Source IP | ✔ | ✔ | limited | Links remote source to target activity |
| Destination port | 22 | 445 | 1514 only for telemetry tests | Identifies network service |
| Username | `LAB-USER-01` | `LAB-USER-01` | `LAB-USER` | Links authentication/process context |
| Workstation name | limited | `KALI-SOC` | local host/process context | Useful for authentication attribution |
| LogonType | 8 | 3 | N/A | Distinguishes authentication/session type |
| LogonId | limited | `0x3209f02` | N/A | Strong session correlation for SMB |
| PID | process/network context | limited | **critical** | Correlates 4688, Sysmon, Task Scheduler |
| ProcessGuid | N/A | limited | **available via Sysmon** | Stable process correlation |
| Parent process | `sshd.exe` context | system SMB service context | **powershell.exe / svchost.exe** | Distinguishes interactive vs scheduled execution |
| Command line | limited | limited | **critical** | Shows exact process/payload action |
| Filename/path | N/A | SMB marker/share files | PowerShell/task markers | Proves artifact effect |
| Task name | N/A | N/A | `INC003-UpdateCheck` | Connects registration and execution |
| Wazuh Agent ID | `001` | `001` | `002` | Prevents cross-host contamination |

---

# 10. Evidence Strength by Incident

## INC-001

```text
Source proof              HIGH
Authentication evidence   HIGH
Protocol-specific logs    HIGH
Network corroboration     HIGH
Wazuh detection           HIGH
Recovery validation       HIGH
```

Overall:

```text
HIGH CONFIDENCE
```

---

## INC-002

```text
Source proof                  HIGH
Authentication evidence       HIGH
Share-level evidence          HIGH
Detailed file-access evidence HIGH locally
Wazuh share visibility        MEDIUM-HIGH
5145 Wazuh visibility         LOW / gap
Recovery validation           HIGH
```

Overall:

```text
HIGH CONFIDENCE
with a documented 5145 visibility gap
```

---

## INC-003

```text
PowerShell code evidence       HIGH
Process correlation            HIGH
File artifact evidence         HIGH
Scheduled task evidence        HIGH
Autonomous re-execution        HIGH
Wazuh 4688 visibility          HIGH
Wazuh exact Sysmon 11/22       LIMITED
Raw unmatched-event evidence   UNAVAILABLE
Recovery validation            HIGH
```

Overall:

```text
HIGH CONFIDENCE
with documented alert/raw-visibility limitations
```

---

# 11. Evidence Handling Lessons

1. **A single alert is not enough.** Correlate endpoint and SIEM evidence.
2. **Event IDs have different evidentiary roles.** Authentication, process, network, file, and task events answer different questions.
3. **PID representation may differ.** Windows Security can use hexadecimal while Sysmon uses decimal.
4. **Time windows matter.** Similar earlier test activity must not be attributed to the incident.
5. **Wazuh alert descriptions require validation.** Use raw event fields and endpoint ground truth.
6. **No Wazuh alert does not automatically mean no collection.**
7. **No raw archive means some transport questions remain unprovable retrospectively.**
8. **Analyst commands can generate telemetry and contaminate broad searches.**
9. **Cleanup evidence is part of the investigation.**
10. **Post-incident sensor health must be verified before closing a case.**

---

# 12. Stage 5.3.2 Completion Status

```text
INC-001 evidence matrix  ✔
INC-002 evidence matrix  ✔
INC-003 evidence matrix  ✔

Cross-incident correlation keys     ✔
Wazuh visibility matrix             ✔
Detection/collection gaps           ✔
Analyst-generated noise documented  ✔
Evidence strength assessment        ✔
```

**Stage 5.3.2 — Evidence Matrix: COMPLETED**

Next:

```text
Stage 5.3.3 — Incident Reports
```

The next stage should convert the technical evidence into analyst-style incident reports containing:

- executive/analyst summary;
- detection source;
- affected asset;
- incident timeline;
- evidence;
- analysis;
- MITRE ATT&CK mapping where justified;
- severity;
- containment/recovery;
- detection gaps;
- recommendations;
- final disposition.




