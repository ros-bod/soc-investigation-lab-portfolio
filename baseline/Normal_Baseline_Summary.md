# SOC Investigation Lab — Stage 4 Master Baseline Summary
## WIN-ENDPOINT-01 — Normal Behavioral Baseline v1

> **Purpose:** consolidated known-good behavioral baseline for the physical Windows 10 endpoint before incident/attack scenarios.  
> **This is a baseline artifact, not the final SOC report.**

---

## 1. Stage 4 status

**Stage 4 — Normal Baseline: COMPLETED**

Completed sub-stages:

```text
4.1  Normal Idle Baseline                         ✔
4.2  Normal User Activity Baseline                ✔
4.3  Normal Authentication & Network Activity     ✔
4.4  Cross-source Event Correlation               ✔
4.5  Baseline Consolidation + Final Health Check  ✔
```

Primary endpoint:

```text
Hostname:     WIN-ENDPOINT-01
OS:           Microsoft Windows 10 Home
Wazuh Agent:  v4.14.7
Agent ID:     001
Manager:      SOC01_Wazuh / 192.168.x.x [LAB-IP-04]
Endpoint IP:  192.168.x.x [LAB-IP-01]
```

---

# 2. Sensor / telemetry state used for this baseline

Stage 4 results are tied to the following telemetry configuration.

## Windows services

Final Stage 4 manifest:

```text
sshd      Stopped  Manual
Sysmon64  Running  Automatic
wazuhsvc  Running  Automatic
```

Interpretation:

- Sysmon and Wazuh Agent were active for the Stage 4 baseline.
- SSH was **not** part of the current normal Stage 4 state.
- SMB remained available through TCP/445.

## Wazuh Agent health

Final endpoint-side state:

```text
status='connected'
last_keepalive='2026-08-12 17:35:31'
last_ack='2026-08-12 17:35:31'
msg_count='38604'
msg_sent='35812'
msg_buffer='0'
```

TCP session:

```text
192.168.x.x [LAB-IP-01]:<ephemeral> → 192.168.x.x [LAB-IP-04]:1514/TCP
State: Established
```

## Local listener relevant to Stage 4

```text
TCP/445  LISTEN
OwningProcess = 4
```

## Sysmon configuration integrity

```text
Path:
C:\Tools\Sysmon\sysmon-soc-lab.xml

SHA256:
0116FDE570EDF1BEA20697E7EE689931BB6993A44967AC8BBB4B544F41957D39
```

The hash matches the Stage 3 telemetry baseline, so Stage 4 was collected under the same Sysmon configuration.

## Wazuh Agent configuration integrity

```text
Path:
C:\Program Files (x86)\ossec-agent\ossec.conf

SHA256:
A12C9A510CF67E77C1E150B0184C246B6739996A98DC983452A5A9FE42CE4601
```

## Wazuh server final state

```text
<logall>no</logall>
<logall_json>no</logall_json>

Agent 001: Active
Agent 001: synchronized

wazuh-manager    active
wazuh-indexer    active
wazuh-dashboard  active
filebeat         active
```

The `StarletteDeprecationWarning` emitted by `agent_groups` was non-blocking; the command completed with:

```text
Agent '001' is synchronized.
```

No manual Python dependency changes were made to the Wazuh-managed environment.

---

# 3. Stage 4.1 — Normal Idle Profile v1

Observation window:

```text
Start:     2026-08-11 17:15:26
End:       2026-08-11 17:20:26
Duration:  5 minutes
```

## Authentication

```text
Security 4624 = 2
Security 4672 = 2
```

Both normal logons were:

```text
User:       SYSTEM
Domain:     NT AUTHORITY
LogonType:  5
Process:    C:\Windows\System32\services.exe
```

The paired `4672` events were consistent with expected `SYSTEM` service privileges.

### Normal idle authentication pattern

```text
SYSTEM
+ NT AUTHORITY
+ LogonType 5
+ services.exe
+ expected 4672
= normal service activity
```

## Process activity

```text
Security 4688 = 32
Sysmon 1      = 32
Sysmon 5      = 30
```

Important correlation:

```text
Security 4688 = Sysmon Event ID 1 = 32 process creations
```

This demonstrates independent telemetry sources observing the same process-creation volume.

## Network activity

```text
Sysmon Event ID 3 = 209
Rate ≈ 41.79 events/min
```

Top processes:

```text
143  svchost.exe
 36  msedgewebview2.exe
 16  System
 10  msedge.exe
  2  backgroundTaskHost.exe
  1  PhoneExperienceHost.exe
  1  MpDefenderCoreService.exe
```

Normal observed destinations/protocols included:

```text
192.168.x.x [LAB-IP-05]:53      DNS
224.0.0.252:5355    LLMNR IPv4
ff02::1:3:5355      LLMNR IPv6
TCP/443             normal Microsoft/browser background traffic
```

## DNS / name resolution

```text
Sysmon Event ID 22 = 23
Rate ≈ 4.60 events/min
```

Observed examples:

```text
fd.api.iris.microsoft.com
default.exp-tas.com
api.msn.com
v20.events.data.microsoft.com
wpad
*.in-addr.arpa
*.ip6.arpa
```

A raw Sysmon DNS sample showed:

```text
Image       : C:\Windows\Sysmon64.exe
User        : NT AUTHORITY\SYSTEM
QueryName   : x.x.x.x.in-addr.arpa.
QueryStatus : 9003
```

This was recorded as instrumentation/observer-effect noise rather than user activity.

## PowerShell idle activity

```text
PowerShell 7:
4103 = 9
4104 = 2

Windows PowerShell 5.1:
4103 = 0
4104 = 0
```

PowerShell 7 events were created by the measurement block itself and are therefore a **known measurement artifact**.

---

# 4. Stage 4.2 — Normal User Activity Profile v1

Observation window:

```text
Duration: ~4.903 minutes
```

Controlled benign activity included:

- Notepad / text-file use;
- Microsoft Edge browsing;
- `example.com` and `microsoft.com`;
- `Get-Date`;
- `whoami`;
- `Get-Process`;
- `Resolve-DnsName example.com`;
- `Test-NetConnection example.com -Port 443`;
- `Get-Item`.

## Idle vs user event rates

| Source | Event | Idle/min | User/min | Main observation |
|---|---|---:|---:|---|
| Security | 4624 Logon | 0.40 | 0.20 | no increase |
| Security | 4672 Special Privileges | 0.40 | 0.20 | no increase |
| Security | 4688 Process Create | 6.40 | 4.28 | process volume did not increase |
| Sysmon | 1 Process Create | 6.40 | 4.28 | same as 4688 |
| Sysmon | 3 Network Connection | 41.79 | 131.55 | ~3.15× increase |
| Sysmon | 5 Process Terminated | 6.00 | 2.86 | lower in this window |
| Sysmon | 11 File Create | 0.60 | 1.63 | ~2.72× increase |
| Sysmon | 22 DNS Query | 4.60 | 9.59 | ~2.08× increase |

### Main behavioral conclusion

For this endpoint, interactive normal user activity was distinguished from idle state more strongly by:

```text
network volume
+ DNS volume
+ file activity
+ process composition
```

than by raw process-creation count alone.

## Process composition

Observed Sysmon Event ID 1 processes included:

```text
4  msedge.exe
3  SearchProtocolHost.exe
2  dllhost.exe
2  SearchFilterHost.exe
2  WmiPrvSE.exe
1  MicrosoftEdgeUpdate.exe
1  FileCoAuth.exe
1  backgroundTaskHost.exe
1  notepad.exe
1  RuntimeBroker.exe
1  smartscreen.exe
1  svchost.exe
1  whoami.exe
```

Total:

```text
Security 4688 = 21
Sysmon 1      = 21
```

## Normal Notepad process chain

```text
ParentImage : C:\Windows\explorer.exe
Image       : C:\Windows\System32\notepad.exe
User        : WIN-ENDPOINT-01\LAB-USER-01
```

Normal interactive pattern:

```text
explorer.exe → notepad.exe
```

## PowerShell process lesson

`pwsh.exe` was already running before the user observation window, so it did not generate a new process-create event in the window. It still generated:

- PowerShell telemetry;
- DNS events;
- a TCP/443 event.

Therefore:

> No new Process Create event does not mean a process was inactive.

`whoami.exe`, by contrast, appeared as a new process because it is an external executable.

## Network composition

```text
455  msedge.exe
163  svchost.exe
 24  System
  1  pwsh.exe
  1  explorer.exe
  1  smartscreen.exe
```

Total:

```text
Sysmon 3 = 645
```

Microsoft Edge accounted for approximately 70.5% of network connection events in this controlled user window.

## DNS correlation

Controlled PowerShell command:

```powershell
Resolve-DnsName example.com
```

Correlation:

```text
PowerShell 4104
    ↓
Resolve-DnsName example.com
    ↓
Sysmon 22
Image = pwsh.exe
QueryName = example.com
```

## FileCreate visibility gap

The file:

```text
C:\SOC-Lab\Stage4-Normal-Baseline\normal-user-note.txt
```

was created but did **not** appear as Sysmon Event ID 11 because the current `FileCreate` filter covers the tested `Downloads` path, not `C:\SOC-Lab`.

Separate validation:

```text
C:\Users\LAB-USER-01\Downloads\normal-baseline-file.txt
```

produced:

```text
Sysmon Event ID 11
Image = pwsh.exe
TargetFilename = ...\Downloads\normal-baseline-file.txt
```

### Visibility lesson

```text
Activity occurred
      ↓
Sensor supports the event
      ↓
Current filter does not match
      ↓
No event generated
```

**Absence of telemetry is not proof of absence of activity.**

---

# 5. Stage 4.3 — Normal Authentication & Network Activity Profile v1

SSH was not enabled for this Stage 4 baseline, so normal remote authentication was measured using SMB plus local/service authentication patterns.

## SMB normal profile

```text
Source host:       WIN-ENDPOINT-03
Source IP:         192.168.x.x [LAB-IP-06]
Source port:       50111
Destination host:  WIN-ENDPOINT-01
Destination IP:    192.168.x.x [LAB-IP-01]
Destination port:  445/TCP
Account:           LAB-USER-01
Authentication:    NTLM
```

### Security 4776

```text
User        : LAB-USER-01
Workstation : WIN-ENDPOINT-03
Status      : 0x0
```

### Security 4624

```text
User        : LAB-USER-01
Domain      : WIN-ENDPOINT-01
LogonType   : 3
LogonId     : 0xcae251
Workstation : WIN-ENDPOINT-03
IpAddress   : 192.168.x.x [LAB-IP-06]
IpPort      : 50111
AuthPackage : NTLM
```

### Security 4672

```text
User     : LAB-USER-01
LogonId  : 0xcae251
```

### Security 4634

```text
User      : LAB-USER-01
LogonId   : 0xcae251
LogonType : 3
```

## Sysmon SMB evidence

```text
Image           : System
User            : NT AUTHORITY\SYSTEM
Protocol        : tcp
Initiated       : false
SourceIp        : 192.168.x.x [LAB-IP-06]
SourcePort      : 50111
DestinationIp   : 192.168.x.x [LAB-IP-01]
DestinationPort : 445
```

Security and Sysmon shared the same source IP and source port (`50111`), giving a high-confidence cross-source match.

## SMB authentication timeline

```text
Sysmon 3
192.168.x.x [LAB-IP-06]:50111 → 192.168.x.x [LAB-IP-01]:445
        ↓
Security 4776
credential validation / Status 0x0
        ↓
Security 4624
LogonType 3 / NTLM / LogonId 0xcae251
        ↓
Security 4672
same LogonId
        ↓
Security 4634
same LogonId / session ended
```

## Normal service authentication

```text
User      : SYSTEM
Domain    : NT AUTHORITY
LogonType : 5
Process   : services.exe
LogonId   : 0x3e7
```

## Normal local authentication observed

```text
User        : LAB-USER-01
Workstation : WIN-ENDPOINT-01
Source IP   : 127.0.0.1
LogonType   : 2
Process     : svchost.exe
4776 Status : 0x0
```

## Event ID 4648 lesson

A `4648` in the same observation window was local:

```text
TargetUser   : LAB-USER-01
TargetServer : localhost
Process      : svchost.exe
IpAddress    : 127.0.0.1
```

It was **not** automatically attributed to SMB.

Lesson:

```text
Same time window ≠ same activity
```

Correlation requires context.

## Logon ID lesson

For authentication timelines:

```text
4624 TargetLogonId
        ↕
4672 SubjectLogonId
        ↕
4634 TargetLogonId
```

For the SMB test:

```text
LogonId = 0xcae251
```

was a stronger correlation key than timestamp alone.

---

# 6. Stage 4.4 — Controlled Event Correlation

Stage 4.4 was **not normal-user behavior**. It was a controlled instrumentation/correlation test.

Correlation marker:

```text
STAGE4-CORR-20260812-164655
```

Controlled action:

```powershell
cmd.exe /c "echo $CorrMarker> `"$CorrFile`""
```

Resulting file:

```text
C:\Users\LAB-USER-01\Downloads\STAGE4-CORR-20260812-164655.txt
```

## PowerShell 4104 — command intent

At `16:50:31`, PowerShell Script Block Logging captured:

```powershell
cmd.exe /c "echo $CorrMarker> `"$CorrFile`""
```

The script block retained variable names rather than only the expanded literal values.

## Security 4688 — process creation

```text
TimeCreated   : 16:50:31
User          : LAB-USER-01
NewProcessId  : 0x2ad8
NewProcess    : C:\Windows\System32\cmd.exe
ParentProcess : ...\pwsh.exe
CommandLine   : resolved command containing STAGE4-CORR-20260812-164655
```

## Sysmon Event ID 1 — enriched process identity

```text
TimeCreated : 16:50:31
ProcessId   : 10968
Image       : C:\Windows\System32\cmd.exe
ParentImage : ...\pwsh.exe
User        : WIN-ENDPOINT-01\LAB-USER-01
ProcessGuid : LAB-PROCESS-01
```

Cross-source PID conversion:

```text
Security PID 0x2ad8 (hex) = 10968 (decimal) = Sysmon ProcessId
```

## Sysmon Event ID 11 — file consequence

```text
TimeCreated    : 16:50:31
ProcessId      : 10968
ProcessGuid    : LAB-PROCESS-01
Image          : C:\Windows\System32\cmd.exe
TargetFilename : ...\Downloads\STAGE4-CORR-20260812-164655.txt
```

Sysmon ID 1 and ID 11 shared the same `ProcessGuid`.

## Wazuh end-to-end confirmation

For the test only, `logall_json` was temporarily set to `yes` and the marker was found in:

```text
/var/ossec/logs/archives/archives.json
```

Wazuh-side records included telemetry from `WIN-ENDPOINT-01`, including PowerShell events containing the marker during analysis.

After validation:

```text
<logall_json>no</logall_json>
```

was restored.

## Full correlation chain

```text
PowerShell 4104
command intent
        ↓
Security 4688
cmd.exe created
parent = pwsh.exe
PID 0x2ad8
        ↓
Sysmon 1
PID 10968
ProcessGuid LAB-PROCESS-01
        ↓
Sysmon 11
same PID + ProcessGuid
marker file created
        ↓
Wazuh Agent
        ↓ TCP/1514
Wazuh Manager
        ↓
archives.json
marker observed
```

---

# 7. Known measurement artifacts / limitations

## Observer effect

The tools used to measure the endpoint also created telemetry:

- PowerShell collection commands produced `4103/4104`;
- Sysmon generated some DNS/reverse-DNS activity;
- PowerShell analysis commands executed on the monitored endpoint generated additional `4103/4104` telemetry, which was then visible in Wazuh.

Analyst rule:

> Separate activity under investigation from activity generated by the analyst or measurement tooling.

## Sysmon FileCreate coverage

Current tested behavior:

```text
Downloads → visible as Sysmon ID 11
C:\SOC-Lab → not visible under current FileCreate filter
```

Do not interpret missing FileCreate events outside covered paths as proof that no file was created.

## Baseline sample size

The Stage 4.1 and 4.2 windows are short controlled samples. They are useful reference points, not statistically complete long-term baselines.

Future baseline refinement should use longer windows and multiple times of day before building strict anomaly thresholds.

---

# 8. Known-good behavioral reference v1

For `WIN-ENDPOINT-01`, the following are currently observed normal patterns **in context**:

```text
SYSTEM + LogonType 5 + services.exe

svchost.exe / System / Edge / Edge WebView
producing substantial background network activity

DNS through 192.168.x.x [LAB-IP-05]
LLMNR UDP/5355
reverse DNS
WPAD queries

explorer.exe → notepad.exe

Edge-heavy TCP/443 activity during interactive browsing

pwsh.exe → example.com DNS
pwsh.exe → TCP/443 during Test-NetConnection

SMB:
known host WIN-ENDPOINT-03
192.168.x.x [LAB-IP-06] → 192.168.x.x [LAB-IP-01]:445/TCP
LAB-USER-01
NTLM
4624 LogonType 3
4776 Status 0x0
matching LogonId/session lifecycle
```

**These are baseline observations, not permanent whitelists.**

A known process, account, domain, IP, or Event ID can still be malicious when context changes.

---

# 9. What should trigger investigation later

Deviation examples:

- unknown source IP for SMB;
- unknown workstation name;
- unexpected account;
- bursts of `4625` before `4624`;
- one source authenticating to many accounts;
- unusual logon type;
- network activity from an unexpected process;
- rare destination port/domain;
- unusual parent-child process chain;
- PowerShell execution after unexpected remote authentication;
- file creation in persistence/startup locations;
- service/registry persistence changes;
- telemetry disappearing because configuration or logging was modified;
- Wazuh buffer growth or agent disconnect;
- baseline configuration hash changing without an approved lab change.

---

# 10. Stage 4 artifact set

```text
WIN-ENDPOINT-01_Normal_Idle_Profile_v1.md
WIN-ENDPOINT-01_Normal_User_Activity_Profile_v1.md
WIN-ENDPOINT-01_Normal_Authentication_and_Network_Activity_Profile_v1.md
Stage4-Baseline-Manifest-<timestamp>.txt   [stored on endpoint]
Stage4_Master_Baseline_Summary_WIN-ENDPOINT-01.md
```

Controlled correlation evidence:

```text
Marker: STAGE4-CORR-20260812-164655
```

---

# 11. Closure statement

Stage 4 established a reproducible, sensor-aware known-good behavioral reference for `WIN-ENDPOINT-01` across:

- idle behavior;
- normal interactive user activity;
- authentication;
- SMB networking;
- process creation;
- DNS;
- file creation visibility;
- PowerShell telemetry;
- cross-source event correlation;
- end-to-end delivery into Wazuh.

The lab is now ready to compare future suspicious activity against this baseline rather than evaluating isolated events without context.

**Stage 4 — Normal Baseline: COMPLETE.**


