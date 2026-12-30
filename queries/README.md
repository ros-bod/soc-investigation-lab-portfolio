# SOC Query Engineering — DQL, KQL & SPL

## DQL — Wazuh Dashboard

Authentication failure hunting:

```
data.win.system.eventID:"4625" AND data.win.eventdata.logonType:"3"
```

IOC detection filtering:

```
rule.id:100950 AND data.destination_ip:"198.51.100.77"
```

Practiced filtering, Boolean operators, field
existence, numeric ranges and event investigation.

## KQL — Azure Data Explorer

Authentication statistics:

```kusto
AuthenticationEvents
| summarize Total = count() by result
```

### Observed Results

| Authentication result | Count |
|---|---:|
| Failed | 2177 |
| Successful | 1692 |
| Total | 3869 |

Time-window aggregation:

```kusto
AuthenticationEvents
| extend EventTime = todatetime(timestamp)
| where result == "Failed Login"
| summarize Attempts=count(), Users=dcount(username) by src_ip, bin(EventTime,15m)
| where Attempts >= 5
| sort by Attempts desc
```

Practiced projection, aggregation, time buckets,
distinct counting, sorting and joins.

## SPL — Splunk Enterprise

Data inventory:

```spl
index=main
| stats count BY sourcetype
| sort - count
```

### Observed Dataset

| Source type | Events |
|---|---:|
| web_traffic | 17172 |
| firewall_logs | 1572 |
| Total | 18744 |

### Field Extraction and Data Quality

An initial firewall action aggregation double-counted
the available records.

Corrected query:

```spl
index=main sourcetype=firewall_logs
| spath input=_raw path=action output=fw_action
| eval fw_action=mvindex(fw_action,0)
| stats count BY fw_action
| sort - count
```

| Firewall action | Corrected count |
|---|---:|
| DENIED | 650 |
| DROPPED | 637 |
| ALLOWED | 285 |
| Total | 1572 |

The corrected aggregation matched the source event count.

## Environment and Scope

- DQL: local Wazuh laboratory.
- KQL: Azure Data Explorer public training dataset.
- SPL: TryHackMe Splunk training environment.

Microsoft Sentinel, Defender XDR and production
Splunk deployments were not performed.

Third-party raw datasets are not included.

## Demonstrated Skills

- Query fundamentals across multiple platforms
- Log filtering and field extraction
- Statistical aggregation
- Authentication analysis
- IOC-based hunting
- Data quality validation
- Query logic adaptation
- Interpretation of detection limitations
