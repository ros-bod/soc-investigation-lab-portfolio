# Threat Hunting and Behavioral Analysis

## Hunting Methodology

1. Define a hypothesis.
2. Identify available telemetry.
3. Filter and aggregate events.
4. Pivot across related data sources.
5. Reconstruct the activity timeline.
6. Compare findings against the normal baseline.
7. Assess existing detection coverage.
8. Document findings and limitations.

## Hunting Scenarios

| Hunt | Telemetry |
|---|---|
| Authentication anomalies | Windows Security 4624, 4625 |
| PowerShell activity | PowerShell 4104, Security 4688 |
| Process behavior | Sysmon, Windows Security |
| Scheduled task persistence | TaskScheduler 129, Security 4688 |
| SMB and lateral movement | Security 5140, 5145, Sysmon 3 |
| Baseline deviations | Process paths, parent processes, event frequency |

## Validated Correlation Example

Controlled authentication failures followed by
successful authentication and SMB share access.

| Relative Time | Event ID | Observation |
|---:|---:|---|
| 0.000 s | 4625 | Authentication failure |
| 3.042 s | 4625 | Authentication failure |
| 6.102 s | 4625 | Authentication failure |
| 36.711 s | 4624 | Successful authentication |
| 36.715 s | 5145 | SMB share access |

Sysmon Event ID 3 corroborated network activity
over TCP/445.

### Correlation Keys

- Endpoint identity
- Account
- Source IP
- Timestamp
- Logon ID
- Process context
- Network protocol and destination port

## Hunt-to-Detection Conversion

Existing Wazuh Rule 100110 was reviewed against
the repeated authentication failure scenario.

No duplicate detection rule was required.

Additional distinct-user analytics were identified
as a potential future improvement.

## Investigation Principles

- Rare activity is not automatically malicious.
- Failed authentication does not prove compromise.
- Loopback SMB activity does not prove lateral movement.
- Process IDs must be correlated with time and context.
- Missing alerts do not prove missing activity.
- Historical alert coverage has limitations.

## Related Artifacts

- [Incident Investigation](../incidents/README.md)
- [Detection Engineering](../detections/README.md)
- [Normal Baseline](../baseline/Normal_Baseline_Summary.md)

## Demonstrated Skills

- Hypothesis-driven threat hunting
- Event filtering and aggregation
- Timeline reconstruction
- Cross-source correlation
- Baseline-driven anomaly analysis
- False positive assessment
- Detection coverage evaluation
