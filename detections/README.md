# Wazuh Detection Engineering Pack v1.1

A custom Wazuh ruleset developed and validated in an authorized SOC lab.

## Artifacts

- [Custom Wazuh Rules v1.1](local_rules-v1.1.xml)
- [Validation Manifest](Stage6-Detection-Pack-v1-Manifest.txt)

## Rule Inventory

| Rule IDs | Detection use case | MITRE ATT&CK |
|---|---|---|
| 100100–100122 | Authentication and SMB correlation | T1110, T1078, T1021.002 |
| 100130–100131 | PowerShell and child-process correlation | T1059.001, T1059.003 |
| 100140–100142 | Scheduled task and PowerShell correlation | T1053.005, T1059.001 |
| 100143–100147 | Known benign scheduled-task noise suppression | N/A |

Total: 14 custom rules.

## Demonstrated Skills

- Custom XML detection rules
- PCRE2 pattern matching
- Multi-event correlation
- MITRE ATT&CK mapping
- Alert severity tuning
- False-positive reduction
- Regression testing and configuration integrity verification

## Validation and Integrity

The canonical v1.1 ruleset preserves the original validated
detection logic and severity levels.

SHA-256:
cb042d72289d34f5db0410c9f8238163514d0b7c3756cbdc40a27beebe9378f5

The checksum was verified after exporting the ruleset
from the Wazuh manager and transferring it to Windows.

## Limitations

Validation was performed in a controlled lab.
Not all suppression rules received the same depth of live A/B testing.

The rules depend on compatible Wazuh built-in rules, decoded fields,
and Windows telemetry configuration. Review and regression-test
them before deploying to another environment.

The version presented here is an archived Stage 6 release,
not a copy of the current active Wazuh configuration.
