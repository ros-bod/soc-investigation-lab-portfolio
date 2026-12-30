# Stage 5.3.1 — Unified Incident Timeline

## SOC Investigation Lab

**Scope:** Stage 5 incidents INC-001, INC-002, INC-003  
**Primary timeline timezone:** EEST / UTC+03:00  
**Wazuh note:** Wazuh `alerts.json` timestamps are UTC unless otherwise shown. Where a Wazuh timestamp is relevant, the corresponding local time is noted or can be derived by adding three hours.

---

# 1. Purpose

This timeline consolidates the three completed Stage 5 investigations into one chronological incident record.

The goal is to correlate:

- attacker/test-source activity;
- Windows Security events;
- Sysmon telemetry;
- Windows PowerShell telemetry;
- Task Scheduler telemetry;
- Wazuh alerts;
- cleanup and post-incident health validation.

Only timestamps and observations confirmed during the laboratory runs are included.

---

# 2. INC-001 — SSH Authentication Failures

## 14 August 2026

### Pre-incident / test window

```text
15:47:56
INC-001 SSH FAILURES START
Target: WIN-ENDPOINT-01 / 192.168.x.x [LAB-IP-01]
Source: Kali_SOC / 192.168.x.x [LAB-IP-02]
```

SSH service state at start:

```text
sshd      Running / Manual
TCP/22    listening
```

### Connectivity check

```text
~15:48:59
Kali_SOC → 192.168.x.x [LAB-IP-01]:22
nc -vz / nc -nvz
TCP/22 confirmed open
```

### Failed SSH authentication

```text
15:49:27
Failed password for LAB-USER-01
Security 4625
Security 4776
OpenSSH/Operational

15:49:30
Failed password for LAB-USER-01
Security 4625
Security 4776
OpenSSH/Operational

15:49:32
Failed password for LAB-USER-01
Security 4625
Security 4776
OpenSSH/Operational
```

Security 4625 pattern:

```text
User          LAB-USER-01
LogonType     8
Status        0xc000006d
SubStatus     0xc000006a
Process       C:\Windows\System32\OpenSSH\sshd.exe
LogonProcess  Advapi
AuthPackage   Negotiate
```

Sysmon network telemetry confirmed SSH connections from:

```text
192.168.x.x [LAB-IP-02] → 192.168.x.x [LAB-IP-01]:22
```

### Wazuh correlation

```text
Agent 001 / WIN-ENDPOINT-01

4625 → Rule 60122 / Level 5
Logon Failure - Unknown user or bad password

4776 → Rule 60104 / Level 5
Windows audit failure event
```

### Incident end

```text
15:52:35
INC-001 SSH FAILURES END
Duration: 278.58 sec
```

### Recovery

```text
sshd → Stopped / Manual
TCP/22 listener → absent
Agent 001 Active
Agent 001 synchronized
wazuh-manager active
wazuh-indexer active
wazuh-dashboard active
filebeat active
```

---

# 3. INC-002 — SMB Authentication and Share Access

## 14 August 2026 — Failed Authentication Phase

```text
20:08:11
INC-002 SMB AUTHENTICATION START
```

Source:

```text
KALI-SOC / 192.168.x.x [LAB-IP-02]
```

Target:

```text
WIN-ENDPOINT-01 / 192.168.x.x [LAB-IP-01]:445
```

### Failed attempts

```text
20:09:45  SMB authentication failure #1
20:09:50  SMB authentication failure #2
20:09:55  SMB authentication failure #3
```

For each attempt:

```text
Security 4625
Security 4776
User          LAB-USER-01
Workstation   KALI-SOC
LogonType     3
Status        0xc000006d
SubStatus     0xc000006a
LogonProcess  NtLmSsp
AuthPackage   NTLM
Source IP     192.168.x.x [LAB-IP-02]
```

Sysmon Event ID 3 correlated each SMB connection to TCP/445.

### Failed phase end

```text
20:10:36
Duration: 145.05 sec
```

Wazuh:

```text
4625 → Rule 60122 / Level 5
4776 → Rule 60104 / Level 5
```

---

## 15 August 2026 — Successful SMB Phase

```text
16:18:20
INC-002 SUCCESSFUL SMB PHASE START
```

Temporary SMB share:

```text
Share: INC002
Path:  C:\Users\LAB-USER-01\Downloads\INC002_SHARE
```

Temporary auditing:

```text
File Share          Success and Failure
Detailed File Share Success and Failure
```

### Successful authentication

```text
16:21:00
Security 4624
Security 4776
```

Session:

```text
User         LAB-USER-01
Workstation  KALI-SOC
Source IP    192.168.x.x [LAB-IP-02]
Source Port  60014
LogonType    3
LogonId      0x3209f02
LogonProcess NtLmSsp
AuthPackage  NTLM
```

### Share access

```text
16:21:00
Security 5140
Share: \\*\INC002
also IPC$
```

### Detailed file/share activity

```text
16:21:25
Security 5145
Directory/share enumeration
RelativeTarget: \

16:22:47
Security 5145
Failed remote path operation
RelativeTarget: tmp\INC002-SMB-MARKER.txt

16:24:08
Security 5145
Successful marker upload
RelativeTarget: INC002-SMB-MARKER.txt

16:24:08
Sysmon 11
C:\Users\LAB-USER-01\Downloads\INC002_SHARE\INC002-SMB-MARKER.txt

16:24:18
Security 5145
Subsequent directory listing

16:25:02
Security 5145
Read/download:
INC2_SHARE_SMB.txt
```

### Wazuh correlation

```text
4624 → Rule 92657 / Level 6
Successful Remote Logon Detected

5140 → Rule 67017 / Level 3
A network share was accessed.
```

The generic successful-logon alert wording was not treated as proof of RDP or Pass-the-Hash; endpoint ground truth showed SMB/NTLM.

### Visibility gap

```text
Security 5145 generated locally
Wazuh-side 5145 not observed
```

The current agent-side Security filter excluded Event ID 5145.

### Successful phase end

```text
16:28:22
Duration: 601.97 sec
```

### Cleanup / recovery

```text
INC002 SMB share removed
INC002_SHARE directory removed
File Share auditing → No Auditing
Detailed File Share auditing → No Auditing
sshd → Stopped / Manual

Agent 001 Active
Agent 001 synchronized
all Wazuh core services active
```

---

# 4. INC-003 — Suspicious PowerShell

## 16 August 2026 — Phase 1

Endpoint:

```text
WIN10-SOC-VM
IP: 192.168.x.x [LAB-IP-03]
Wazuh Agent: 002
PowerShell: Windows PowerShell 5.1
```

Telemetry-ready snapshot created before incident:

```text
Stage-5-Win10VM-Telemetry-Ready
UUID: LAB-SNAPSHOT-01
```

### Phase 1 start

```text
14:44:13
INC-003 SUSPICIOUS POWERSHELL START
```

### PowerShell marker

```text
14:44:21
PowerShell 4104
INC003-POWERSHELL-ACTIVITY
```

### Network/session discovery

```text
14:45:40
PowerShell 4104
Get-NetTCPConnection -State Established
```

### DNS query

```text
14:46:14
PowerShell 4104
Resolve-DnsName example.com

14:46:17
Sysmon 22
QueryName: example.com
ProcessId: 7936
Image: powershell.exe
```

### File creation

```text
14:46:50
PowerShell 4104
Set-Content → INC003-PS-MARKER.txt

14:46:50
Sysmon 11
Target:
C:\Users\LAB-USER\Downloads\INC003-PS-MARKER.txt
ProcessId: 7936
```

### Child process

```text
14:47:27
powershell.exe → cmd.exe
```

Security:

```text
Event ID:       4688
NewProcessId:   0x678
NewProcessName: C:\Windows\System32\cmd.exe
Parent:         powershell.exe
CommandLine:    cmd.exe /c "echo INC003-CMD-CHILD"
```

Sysmon:

```text
Event ID:   1
ProcessId:  1656
Image:      cmd.exe
Parent:     powershell.exe
```

Correlation:

```text
0x678 hexadecimal = 1656 decimal
```

### Phase 1 end

```text
~14:47:57
Duration: 223.39 sec
```

### Wazuh Phase 1

Observed:

```text
4104 → Rule 91815 / Level 4
Powershell executing process discovery

4104 → Rule 91816 / Level 4
Powershell script querying system environment variables

4688 → Rule 67027 / Level 3
A process was created.
```

Sysmon 11 and 22 were confirmed locally but did not appear as matching Wazuh alerts.

Manager configuration remained:

```xml
<logall>no</logall>
<logall_json>no</logall_json>
```

Therefore unmatched raw events could not be retrospectively verified through a current `archives.json`.

---

# 5. INC-003 — Phase 2 Controlled Scheduled Task Persistence

## Clean Phase 2 baseline

```text
17:24:27
CLEAN SCHEDULED TASK PHASE START
```

Before the final run:

```text
INC003-UpdateCheck task → absent
INC003-TASK-MARKER.txt → False
```

### Task registration

```text
~17:30:37
INC003-UpdateCheck registered
State: Ready
```

Action:

```text
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
-NoProfile -Command "Set-Content ... INC003-TASK-MARKER.txt ..."
```

TaskScheduler Operational recorded registration/configuration activity.

Wazuh later observed registration activity for Agent 002, including Rule 67014.

### Manual execution

```text
17:33:29
Start-ScheduledTask INC003-UpdateCheck
```

Task Scheduler execution chain:

```text
325 → queued
129 → powershell.exe launched / PID 6848
100 → task instance started
200 → action started
110 → execution started
201 → action completed / return code 0
102 → task completed
```

Security 4688:

```text
17:33:29
powershell.exe
PID: 0x1ac0
Parent: svchost.exe
CommandLine contains INC003-TASK-MARKER
```

Sysmon 1:

```text
17:33:29
powershell.exe
PID: 6848
Parent: svchost.exe
User: WIN-ENDPOINT-02\LAB-USER
```

Correlation:

```text
TaskScheduler PID 6848
Security PID 0x1ac0
Sysmon PID 6848

0x1ac0 hexadecimal = 6848 decimal
```

PowerShell:

```text
17:33:30
4104
Set-Content -Path ...\INC003-TASK-MARKER.txt
-Value INC003-SCHEDULED-TASK-EXECUTED
```

Sysmon:

```text
17:33:30
Event ID 11
TargetFilename:
C:\Users\LAB-USER\Downloads\INC003-TASK-MARKER.txt
ProcessId: 6848
```

Marker metadata after first execution:

```text
CreationTime  17:33:30
LastWriteTime 17:33:30
```

### Autonomous scheduled execution

The trigger was configured for approximately ten minutes after registration.

Later:

```text
17:40:40
LastRunTime:    17:40:40
LastTaskResult: 0
```

Marker:

```text
CreationTime:  17:33:30
LastWriteTime: 17:40:40
```

This confirmed a second autonomous execution of the scheduled task without another manual `Start-ScheduledTask`.

Wazuh also recorded a matching later PowerShell 4688 around the trigger time.

---

# 6. INC-003 Cleanup / Recovery

Incident artifacts removed:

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

Telemetry remained enabled:

```text
Sysmon64  Running / Automatic
wazuhsvc  Running / Automatic
Process Creation auditing → Success

Sysmon/Operational         True
PowerShell/Operational     True
TaskScheduler/Operational  True
```

Agent transport:

```text
192.168.x.x [LAB-IP-03] → 192.168.x.x [LAB-IP-04]:1514
Established

status='connected'
msg_buffer='0'
```

Final server-side check:

```text
Agent ID:   002
Agent Name: WIN10-SOC-VM
Status:     Active

Agent '002' is synchronized.

wazuh-manager    active
wazuh-indexer    active
wazuh-dashboard  active
filebeat         active
```

---

# 7. Cross-Incident Chronology

```text
14 Aug 2026
15:47:56 ─ INC-001 starts
15:49:27 ─ SSH failure #1
15:49:30 ─ SSH failure #2
15:49:32 ─ SSH failure #3
15:52:35 ─ INC-001 ends

20:08:11 ─ INC-002 failed-auth phase starts
20:09:45 ─ SMB failure #1
20:09:50 ─ SMB failure #2
20:09:55 ─ SMB failure #3
20:10:36 ─ failed-auth phase ends

15 Aug 2026
16:18:20 ─ INC-002 successful phase starts
16:21:00 ─ SMB authentication success / LogonType 3
16:21:00 ─ share access / 5140
16:21:25 ─ share enumeration / 5145
16:22:47 ─ failed remote path operation / 5145
16:24:08 ─ successful marker upload / 5145 + Sysmon 11
16:25:02 ─ file read/download / 5145
16:28:22 ─ INC-002 successful phase ends

16 Aug 2026
14:44:13 ─ INC-003 Phase 1 starts
14:44:21 ─ PowerShell incident marker / 4104
14:45:40 ─ network connection discovery / 4104
14:46:14 ─ DNS command / 4104
14:46:17 ─ DNS query / Sysmon 22
14:46:50 ─ marker file creation / 4104 + Sysmon 11
14:47:27 ─ PowerShell → cmd.exe / 4688 + Sysmon 1
~14:47:57 ─ Phase 1 ends

17:24:27 ─ clean Scheduled Task phase begins
~17:30:37 ─ INC003-UpdateCheck registered
17:33:29 ─ manual task execution begins
17:33:29 ─ scheduled powershell.exe / PID 6848
17:33:30 ─ payload 4104 + marker Sysmon 11
17:40:40 ─ autonomous trigger execution confirmed
post-17:40 ─ task and marker artifacts removed
~18:00 ─ endpoint health validation
post-cleanup ─ Agent 002 Active/synchronized; Wazuh core services active
```

---

# 8. Stage 5.3.1 Conclusion

The three incidents demonstrate progressively richer correlation:

```text
INC-001
Authentication failure
Security + OpenSSH + Sysmon + Wazuh

INC-002
Authentication + session + share/file access
Security + Sysmon + Wazuh

INC-003
Process + PowerShell + file + scheduled persistence
Security + Sysmon + PowerShell + TaskScheduler + Wazuh
```

The timeline also demonstrates that:

- timestamps and time zones must be normalized;
- event counts alone are insufficient;
- source attribution must include agent/host identity;
- endpoint telemetry and SIEM alert coverage differ;
- analyst commands can generate investigation noise;
- cleanup and post-incident health validation belong to the incident lifecycle.

**Stage 5.3.1 — Unified Incident Timeline: COMPLETED**




