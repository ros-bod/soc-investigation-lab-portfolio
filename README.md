# SOC Investigation Lab

## Overview

A hands-on cybersecurity home lab designed to develop
practical Security Operations Center (SOC) skills.

The project covers the complete security operations
lifecycle, from telemetry collection and baseline analysis
to incident investigation, detection engineering,
threat hunting, response automation and security hardening.

## Project Highlights

- 6 virtual machines
- 3 documented security incident investigations
- 14 custom Wazuh detection rules
- 2 validated MITRE ATT&CK sub-techniques
- 4 Python-based SOC automation components
- 3 validated AI-assisted analysis scenarios
- Practical DQL, KQL and SPL query exercises
- 10 selected validation screenshots

## Portfolio

| Module | Description |
|---|---|
| [Lab Architecture](architecture/README.md) | Virtualization, network topology and security components |
| [Normal Baseline](baseline/Normal_Baseline_Summary.md) | Endpoint behavior and telemetry analysis |
| [Incident Investigation](incidents/README.md) | Three incidents investigated through closure |
| [Detection Engineering](detections/README.md) | Custom Wazuh detection pack and validation |
| [Threat Hunting](hunting/README.md) | Hypothesis-driven hunting and event correlation |
| [SOC Automation](soar/README.md) | Python-based SOAR workflow and triage policy |
| [Identity and Endpoint Security](hardening/README.md) | Active Directory, GPO, Defender and Entra ID |
| [Network Security](network-security/README.md) | IDS/IPS, Zero Trust, ZTNA and NAC |
| [Threat Intelligence](threat-intelligence/README.md) | MISP, STIX 2.1 and TAXII 2.1 |
| [AI SOC Assistant](ai-soc-assistant/README.md) | LLM-assisted analysis and prompt injection testing |
| [Query Engineering](queries/README.md) | DQL, KQL and SPL |
| [MITRE ATT&CK](mitre-attack/README.md) | Validated detection coverage |

## Security Technologies

| Category | Technologies |
|---|---|
| SIEM and monitoring | Wazuh |
| Endpoint telemetry | Sysmon, Windows Event Logs, PowerShell Logging |
| Endpoint security | Microsoft Defender Antivirus, Windows Firewall |
| Identity | Active Directory, GPO, Kerberos, Entra ID concepts |
| Network security | pfSense, Suricata, NGINX, FreeRADIUS |
| Threat intelligence | MISP, STIX, TAXII |
| Virtualization | Oracle VirtualBox |
| Operating systems | Windows, Ubuntu Server, Kali Linux, FreeBSD |
| Scripting | Python, PowerShell, Bash |
| Query languages | DQL, KQL, SPL |
| Frameworks | MITRE ATT&CK |

## Incident Investigation

| Incident | Scenario | Severity | Status |
|---|---|---|---|
| INC-001 | SSH authentication failures | Low | Closed |
| INC-002 | SMB authentication and share access | Medium | Closed |
| INC-003 | Suspicious PowerShell and persistence | High | Closed |

## Security Operations Workflow

Telemetry Collection
-> Baseline Analysis
-> Alert Triage
-> Investigation
-> Evidence Correlation
-> Containment
-> Recovery
-> Incident Closure
-> Detection Improvement

## Validation and Evidence

The portfolio includes selected screenshots, incident
reports, detection rules, Python scripts, structured
JSON artifacts and SHA-256 integrity manifests.

[View Validation Evidence](evidence/README.md)

## Scope and Limitations

This is an independent educational home lab.

All security testing was performed within authorized
laboratory or training environments.

Enterprise cloud identity scenarios and selected
security control exercises were simulated.

No claim of production SOC deployment, commercial
SOAR implementation or complete ATT&CK coverage is made.

Private telemetry, credentials and sensitive
configuration data are excluded from the repository.

## Career Focus

SOC Analyst / Security Operations

Focused on alert investigation, detection engineering,
threat hunting, incident response, and responsible
security automation.
