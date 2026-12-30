# Network Security — IDS/IPS, Zero Trust, ZTNA & NAC

## Overview

A practical network security lab built with pfSense,
Suricata, Kali Linux, NGINX and FreeRADIUS.

## IDS and IPS

- Suricata IDS deployment and signature testing
- Emerging Threats Open rules
- Custom ICMP and TCP SYN detection rules
- PCAP and TShark analysis
- Legacy IPS blocking and recovery testing
- PF block table verification
- Alert tuning and regression testing

Legacy IPS tests verified PF block table insertion
and removal. Full inline IPS was not implemented.

## Detection Regression Results

| Metric | Before | After | Delta |
|---|---:|---:|---:|
| Total alerts | 58784 | 58790 | +6 |
| TCP invalid checksum | 52641 | 52641 | 0 |
| UDP invalid checksum | 4183 | 4183 | 0 |
| Custom SID 9000102 | 17 | 18 | +1 |
| Custom SID 9000103 | 74 | 79 | +5 |

Checksum alerts represented 96.67% of the accumulated
baseline alert volume.

Targeted suppression was applied to two specific
signatures for the designated lab source.

The observed regression test produced no new
checksum alerts while custom detection remained active.

[Regression Results CSV](regression-results.csv)

## Zero Trust

- Scoped least-privilege firewall policies
- Positive and negative access testing
- Firewall log verification
- Policy decision and enforcement concepts
- Simulated MFA, JIT and session revocation scenarios

## ZTNA-Style Lab Gateway

- NGINX HTTPS reverse proxy
- Authentication and TLS certificate validation
- Backend isolation using loopback binding
- Authorized gateway access on TCP/8443
- Direct backend access on TCP/8080 blocked
- HTTP 401 and HTTP 200 validation
- Authentication log analysis

## Network Access Control

- FreeRADIUS deployment
- Access-Accept and Access-Reject testing
- RADIUS VLAN authorization attributes
- Authentication log analysis
- Simulated posture assessment and quarantine policies

## Operational Readiness

- Configuration backup and SHA-256 verification
- Virtual machine snapshots
- Service health checks
- Post-reboot connectivity verification
- Detection regression testing

## Limitations

This is a controlled educational lab.

Full inline IPS, enterprise ZTNA, physical 802.1X
enforcement and central network telemetry integration
with Wazuh were not validated.

Six additional signature matches do not represent
six separate attacks.

A would-drop alert with blocking disabled is not
evidence of actual packet prevention.

Backup creation and checksum verification do not
demonstrate successful disaster recovery.

## Privacy

Raw alert logs, packet captures, configuration backups
and private network identifiers are excluded from
the public portfolio.

## Demonstrated Skills

- Network traffic analysis
- IDS/IPS monitoring
- Detection engineering
- Alert noise reduction
- Stateful firewall policy management
- Network segmentation
- TLS and reverse proxy configuration
- AAA and RADIUS fundamentals
- Security control validation
