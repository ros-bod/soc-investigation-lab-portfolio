# MITRE ATT&CK — Validated Detection Coverage

This ATT&CK Navigator layer documents detection scenarios validated
using custom Wazuh rules and Windows endpoint telemetry.

## Validated Techniques

| Technique | Name | Wazuh Rules | Evidence |
|---|---|---|---|
| T1059.001 | PowerShell | 100130, 100131 | PowerShell 4104, Security 4688 |
| T1059.003 | Windows Command Shell | 100131 | Security 4688 |

The validation correlated PowerShell script-block activity with
child-process creation using matching endpoint identity, process
IDs, timestamps, and laboratory markers.

## Navigator Layer

[Download the ATT&CK Navigator JSON](soc_investigation_lab_-_validated_detection_coverage.json)

Open the JSON layer using:
https://mitre-attack.github.io/attack-navigator/

Green indicates a validated detection scenario, not complete
coverage of every possible technique implementation.

## Related Artifacts

- [Wazuh Detection Engineering Pack](../detections/README.md)
- [Incident Investigation Reports](../incidents/README.md)

## Scope

All evidence comes from controlled laboratory simulations.
The layer does not claim organization-wide ATT&CK coverage.
