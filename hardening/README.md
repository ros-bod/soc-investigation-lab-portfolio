# Identity and Endpoint Security

## Active Directory

- Windows workstation domain join
- Domain secure channel verification
- Kerberos TGT and service ticket validation
- Group Policy configuration and deployment
- GPO backup and effective policy verification

## Windows Security Baseline

| Security Control | Validated State |
|---|---|
| SMBv1 | Disabled |
| SMBv2 | Enabled |
| SMB signing | Required |
| Insecure guest logons | Disabled |
| NTLM authentication | NTLMv2 only |
| LLMNR | Disabled |
| Windows Firewall | All profiles enabled |
| Default inbound traffic | Block |
| Default outbound traffic | Allow |
| Dropped packet logging | Enabled |
| Firewall log size | 16 MiB per profile |
| PowerShell Script Block Logging | Enabled |
| PowerShell Module Logging | Enabled |
| PowerShell Transcription | Enabled |

## Microsoft Defender and Wazuh

- Endpoint protection status verification
- Real-time protection and behavior monitoring
- Defender Operational Event Log collection
- Wazuh agent configuration
- Raw event archive visibility
- Filebeat and indexer integration
- Dashboard query validation

### Validated Event IDs

| Event ID | Description |
|---|---|
| 4103 | PowerShell Module Logging |
| 4104 | PowerShell Script Block Logging |
| 1000 | Defender scan started |
| 1001 | Defender scan completed |

## Telemetry Validation Pipeline

Windows Event Log
-> Wazuh Agent
-> Wazuh Manager Archives
-> Filebeat
-> Indexer
-> Dashboard

## Entra ID — Simulated Identity Incident Response

- Credential compromise investigation
- MFA manipulation and authentication abuse
- Conditional Access policy evaluation
- Privileged account security and PIM
- Service principals and workload identities
- Credential lifecycle management
- Identity persistence detection
- Blast-radius analysis
- Containment, eradication and recovery planning
- Risk-based detection and alert prioritization

## Change Management

- Configuration baseline verification
- Controlled security policy changes
- Effective configuration validation
- Telemetry continuity checks
- GPO backups and rollback planning
- Virtual machine snapshots

## Limitations

Active Directory and Windows endpoint hardening
were performed in a virtualized laboratory.

Entra ID incident response and hardening exercises
were conducted as simulated training scenarios,
not in a production cloud tenant.

## Demonstrated Skills

- Active Directory security
- Group Policy management
- Windows endpoint hardening
- Identity security
- Kerberos and SMB fundamentals
- Microsoft Defender telemetry
- SIEM integration and troubleshooting
- Identity incident response
