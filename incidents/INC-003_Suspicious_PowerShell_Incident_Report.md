# INC-003 — Suspicious PowerShell and Scheduled Task Persistence

## SOC Investigation Lab — Stage 5.3.3 Incident Report

### 1. Case Metadata

| Field | Value |
|---|---|
| Incident ID | INC-003 |
| Title | Suspicious PowerShell and Scheduled Task Persistence |
| Date | 16 August 2026 |
| Endpoint | `WIN10-SOC-VM` |
| Windows hostname | `WIN-ENDPOINT-02` |
| Endpoint IP | `192.168.x.x [LAB-IP-03]` |
| Wazuh manager | `SOC01_Wazuh / 192.168.x.x [LAB-IP-04]` |
| Wazuh agent | `002 / WIN10-SOC-VM` |
| PowerShell | Windows PowerShell 5.1 |
| Severity | **High** |
| Confidence | **High** |
| Final disposition | **True Positive — Authorized laboratory simulation** |
| Status | **Closed** |

---

## 2. Executive Summary

INC-003 simulated suspicious PowerShell activity and persistence through a Windows Scheduled Task on the snapshot-backed Windows 10 VM `WIN10-SOC-VM`.

Phase 1 generated discovery behavior, DNS activity, file creation, and child-process execution. PowerShell Event ID `4104` captured the actual script blocks. Sysmon Event IDs `22`, `11`, and `1` corroborated DNS, file, and process activity, while Security Event ID `4688` provided native process-creation evidence. PID conversion proved that Security and Sysmon referred to the same `cmd.exe` process.

Phase 2 registered a task named `INC003-UpdateCheck` that launched Windows PowerShell 5.1 and wrote `INC003-TASK-MARKER.txt`. Task Scheduler telemetry linked the task to PowerShell PID `6848`; Security 4688 recorded the same process as hexadecimal PID `0x1ac0`; Sysmon Event ID `1` recorded PID `6848`; PowerShell 4104 recorded the `Set-Content` payload; and Sysmon 11 recorded the resulting file.

The task was first started manually and then executed automatically by its configured trigger at `17:40:40`. The marker file's `CreationTime=17:33:30` and `LastWriteTime=17:40:40`, together with `LastRunTime=17:40:40` and `LastTaskResult=0`, confirmed autonomous re-execution.

All incident artifacts were removed, telemetry was left enabled, Wazuh Agent 002 remained connected and synchronized, and all Wazuh core services were healthy.

---

## 3. Telemetry Baseline

Before execution, the VM was prepared with:

```text
Security 4688 + command line
Sysmon 1 / 3 / 11 / 22
PowerShell 4103 / 4104
PowerShell Transcription
TaskScheduler/Operational
Wazuh Agent 002
```

Telemetry-ready snapshot:

```text
Stage-5-Win10VM-Telemetry-Ready
UUID: LAB-SNAPSHOT-01
```

Wazuh transport:

```text
192.168.x.x [LAB-IP-03] → 192.168.x.x [LAB-IP-04]:1514
Established
```

---

## 4. Detection and Triage

### Wazuh alerts observed during INC-003

```text
Rule 91815 / Level 4
Powershell executing process discovery

Rule 91816 / Level 4
Powershell script querying system environment variables

Rule 67027 / Level 3
A process was created.

Rule 67014 / Level 3
Task Scheduler registration-related alert
```

### Investigation questions

1. What exact PowerShell code executed?
2. Which process generated the file and DNS activity?
3. Did PowerShell spawn child processes?
4. Was a persistence artifact registered?
5. What process did Task Scheduler launch?
6. Did the task execute autonomously?
7. Which local events became Wazuh alerts?
8. Were there collection or alert-level visibility gaps?

---

## 5. Phase 1 Timeline

```text
14:44:13
INC-003 SUSPICIOUS POWERSHELL START

14:44:21
PowerShell 4104
INC003-POWERSHELL-ACTIVITY

14:45:40
PowerShell 4104
Get-NetTCPConnection -State Established

14:46:14
PowerShell 4104
Resolve-DnsName example.com

14:46:17
Sysmon 22
QueryName example.com
PID 7936

14:46:50
PowerShell 4104
Set-Content → INC003-PS-MARKER.txt

14:46:50
Sysmon 11
INC003-PS-MARKER.txt
PID 7936

14:47:27
Security 4688
powershell.exe → cmd.exe
PID 0x678

14:47:27
Sysmon 1
cmd.exe
PID 1656

~14:47:57
Phase 1 end
Duration: 223.39 sec
```

---

## 6. Phase 1 Evidence

### PowerShell 4104

Relevant script blocks included:

```powershell
$Inc3Marker = "INC003-POWERSHELL-ACTIVITY"
```

```powershell
Get-NetTCPConnection -State Established
```

```powershell
Resolve-DnsName example.com
```

```powershell
Set-Content ...\INC003-PS-MARKER.txt
```

Script Block Logging also captured internal module implementation code. That content was treated as PowerShell logging noise rather than user-authored suspicious code.

### Sysmon 22

```text
Image:       powershell.exe
ProcessId:   7936
QueryName:   example.com
QueryStatus: 0
```

### Sysmon 11

```text
Image:          powershell.exe
ProcessId:      7936
TargetFilename: C:\Users\LAB-USER\Downloads\INC003-PS-MARKER.txt
```

### Security 4688

```text
NewProcessId:      0x678
NewProcessName:    C:\Windows\System32\cmd.exe
ParentProcessName: powershell.exe
CommandLine:       cmd.exe /c "echo INC003-CMD-CHILD"
```

### Sysmon 1

```text
ProcessId:    1656
Image:        C:\Windows\System32\cmd.exe
ParentImage:  powershell.exe
CommandLine:  cmd.exe /c "echo INC003-CMD-CHILD"
```

PID correlation:

```text
0x678 hex = 1656 decimal
```

---

## 7. Phase 1 Wazuh Correlation

Observed:

```text
4104 → Rule 91815
4104 → Rule 91816
4688 → Rule 67027
```

Sysmon 11 and Sysmon 22 were confirmed locally but did not produce matching entries in `alerts.json`.

Manager settings:

```xml
<logall>no</logall>
<logall_json>no</logall_json>
```

Therefore unmatched raw events could not be retrospectively confirmed at manager level. This was classified as an **alert/raw-visibility limitation**, not proof of transport failure.

---

## 8. Phase 2 — Scheduled Task Registration

Clean phase start:

```text
17:24:27
Task INC003-UpdateCheck → absent
INC003-TASK-MARKER.txt → False
```

Registered task:

```text
TaskName:    INC003-UpdateCheck
State:       Ready
Description: INC-003 controlled scheduled-task persistence test
```

Action:

```text
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
-NoProfile -Command "Set-Content -Path '...\INC003-TASK-MARKER.txt' -Value 'INC003-SCHEDULED-TASK-EXECUTED'"
```

Task Scheduler registration activity occurred at approximately `17:30:37`.

Wazuh observed task-registration activity for Agent 002, including Rule `67014`.

---

## 9. Phase 2 — Manual Task Execution

Manual start:

```text
17:33:29
Start-ScheduledTask INC003-UpdateCheck
```

Task Scheduler execution sequence:

```text
325 → instance queued
129 → PowerShell action launched / PID 6848
100 → task instance started
200 → action started
110 → execution started
201 → action completed / return code 0
102 → task completed
```

### Security 4688

```text
Time:              17:33:29
NewProcessId:      0x1ac0
NewProcessName:    powershell.exe
ParentProcessName: C:\Windows\System32\svchost.exe
CommandLine:       Set-Content ... INC003-TASK-MARKER.txt
```

### Sysmon 1

```text
Time:            17:33:29
ProcessId:       6848
Image:           powershell.exe
ParentImage:     svchost.exe
ParentProcessId: 1392
User:            WIN-ENDPOINT-02\LAB-USER
ProcessGuid:     available
```

PID correlation:

```text
TaskScheduler 129 → 6848
Security 4688     → 0x1ac0
Sysmon 1          → 6848

0x1ac0 hex = 6848 decimal
```

### PowerShell 4104

```powershell
Set-Content -Path 'C:\Users\LAB-USER\Downloads\INC003-TASK-MARKER.txt' `
            -Value 'INC003-SCHEDULED-TASK-EXECUTED'
```

### Sysmon 11

```text
Image:          powershell.exe
ProcessId:      6848
TargetFilename: C:\Users\LAB-USER\Downloads\INC003-TASK-MARKER.txt
```

### Physical artifact

```text
Content:
INC003-SCHEDULED-TASK-EXECUTED

CreationTime:
17:33:30
```

---

## 10. Autonomous Persistence Execution

The task trigger later fired automatically.

Validation:

```text
LastRunTime:    17:40:40
LastTaskResult: 0
```

Marker metadata:

```text
CreationTime:  17:33:30
LastWriteTime: 17:40:40
```

Interpretation:

```text
17:33 manual execution
        ↓
marker created

17:40 scheduled trigger
        ↓
task executes without another manual Start-ScheduledTask
        ↓
same marker rewritten
```

Wazuh also recorded a later matching PowerShell 4688 around the scheduled trigger time.

This is the strongest evidence in the case that the registered Scheduled Task behaved as an autonomous persistence-like mechanism.

---

## 11. Full Correlation Chain

```text
INC003-UpdateCheck
        ↓
TaskScheduler 106 / registration
        ↓
TaskScheduler 129
powershell.exe PID 6848
        ↓
Security 4688
PID 0x1ac0
        ↓
Sysmon 1
PID 6848 / ProcessGuid
        ↓
PowerShell 4104
Set-Content payload
        ↓
Sysmon 11
INC003-TASK-MARKER.txt
        ↓
TaskScheduler 201 / 102
return code 0 / completion
        ↓
scheduled trigger
        ↓
autonomous re-execution at 17:40:40
```

---

## 12. Analyst-Generated Noise

During Wazuh-side investigation, commands such as:

```text
sudo jq ...
sudo grep ...
```

were themselves logged on monitored Wazuh host Agent `000`.

Observed evidence included:

```text
USER=root ; COMMAND=/usr/bin/jq -Rrc ...
```

Because the search command contained INC-003 markers, broad text searches could match the analyst's own newly generated alerts.

Mitigation:

```jq
.agent.id == "002"
```

This demonstrated the observer effect and the importance of source attribution during SOC investigations.

---

## 13. MITRE ATT&CK Mapping — Analyst Assessment

| Technique | Mapping | Evidence |
|---|---|---|
| `T1059.001` | PowerShell | PowerShell 5.1 script execution captured by 4104 |
| `T1057` | Process Discovery | `Get-Process` activity |
| `T1016` | System Network Configuration Discovery | `Get-NetIPConfiguration` / `Get-NetTCPConnection` |
| `T1033` | System Owner/User Discovery | `whoami` |
| `T1082` | System Information Discovery | `hostname` / host-identification behavior |
| `T1053.005` | Scheduled Task/Job: Scheduled Task | Registration and autonomous execution of `INC003-UpdateCheck` |

These mappings are analyst assessments based on the observed laboratory behavior.

---

## 14. Severity Assessment

**Severity: High**

Rationale:

- PowerShell was used for discovery and file operations;
- a Scheduled Task persistence artifact was registered;
- the task launched PowerShell via service/task infrastructure;
- the task executed successfully;
- the task later re-executed autonomously;
- behavior crossed multiple telemetry domains.

The activity was authorized and caused no business impact, but the same behavioral pattern in production would warrant high-priority investigation.

---

## 15. Detection / Visibility Gaps

### Sysmon 11 / 22

```text
Local generation: confirmed
Wazuh collector:  confirmed running
Matching alert:   not observed
Raw proof:        unavailable because logall_json=no
```

### Detailed Task Scheduler execution

Local TaskScheduler Operational logs contained richer execution detail than `alerts.json`.

### PowerShell 4104

4104 provided excellent content visibility but also generated substantial module/internal-code noise.

---

## 16. Containment and Recovery

Removed:

```text
INC003-UpdateCheck
INC003-TASK-MARKER.txt
INC003-PS-MARKER.txt
```

Validation:

```text
Task absent
INC003-TASK-MARKER.txt → False
INC003-PS-MARKER.txt   → False
```

Telemetry intentionally remained enabled:

```text
Sysmon64  Running / Automatic
wazuhsvc  Running / Automatic
Process Creation auditing → Success

Sysmon/Operational         True
PowerShell/Operational     True
TaskScheduler/Operational  True
```

Wazuh state:

```text
status='connected'
msg_buffer='0'
192.168.x.x [LAB-IP-03] → 192.168.x.x [LAB-IP-04]:1514 Established
```

Server-side:

```text
Agent 002 Active
Agent 002 synchronized

wazuh-manager    active
wazuh-indexer    active
wazuh-dashboard  active
filebeat         active
```

---

## 17. Recommendations

- Keep PowerShell Script Block Logging, Module Logging, and process-creation command-line logging enabled.
- Build a custom correlation for:
  `Task registration → powershell.exe from task/service context → 4104 payload → file/process/network effect`.
- Add detections for suspicious PowerShell parentage and scheduled-task execution.
- Evaluate custom Sysmon 11/22 rules where file/DNS activity should generate alerts.
- Consider temporary or selectively scoped raw event archiving during investigations when unmatched-event validation is required, balancing disk usage.
- Filter Wazuh investigations by agent ID and incident time window before marker text.
- Maintain the telemetry-ready snapshot for repeatable future scenarios.

---

## 18. Final Disposition

```text
Detection:             Valid
PowerShell activity:   Confirmed
Discovery:             Confirmed
File creation:         Confirmed
Child process:         Confirmed
Scheduled task:        Confirmed
Manual execution:      Confirmed
Autonomous execution:  Confirmed
Compromise:            Authorized lab simulation
Cleanup:               Completed
Telemetry health:      Verified
Case status:           CLOSED
```




