# SOC Investigation Lab — Architecture

## Overview

A virtualized SOC home lab designed to practice security monitoring,
incident investigation, detection engineering, network security,
identity security, threat intelligence, and incident response.

## Network Topology

```mermaid
flowchart TB
    subgraph LAN["Physical LAN"]
        HOST["Windows 11 Host"]
        LAPTOP["Windows 10 Laptop"]
        ROUTER["Home Router"]
    end

    subgraph LAB["Oracle VirtualBox"]
        FW["pfSense"]
        KALI["Kali Linux"]
        WAZUH["SOC01 Wazuh"]
        INTERNAL["intnet"]
        CTI["soc-cti"]
        WIN10["Windows 10 VM"]
        DC["DC01"]
        MISP["SOC02 MISP"]
        NAT["VirtualBox NAT"]

        FW --- INTERNAL
        INTERNAL --- WIN10
        INTERNAL --- DC
        WAZUH --- CTI
        CTI --- MISP
        MISP --- NAT
    end

    LAN ---|Bridged WAN| FW
    LAN ---|Bridged| KALI
    LAN ---|Bridged| WAZUH
```

## Virtual Machines

| Virtual Machine | vCPU | RAM | Network |
|---|---:|---:|---|
| Windows 10 | 2 | 3 GB | intnet |
| pfSense | 1 | 2 GB | Bridged + intnet |
| Kali_SOC | 2 | 2 GB | Bridged |
| SOC01_Wazuh | 4 | 5 GB | Bridged + soc-cti |
| DC01 | 2 | 3 GB | intnet |
| SOC02_MISP | 4 | 6 GB | NAT + soc-cti |

## Security Components

- Wazuh SIEM: centralized monitoring and detection.
- Sysmon and Windows Event Logging: endpoint telemetry.
- pfSense and Suricata: network security monitoring.
- Active Directory: identity and workstation security.
- MISP: cyber threat intelligence.
- Kali Linux: authorized security testing.

## Scope and Privacy

The topology reflects the VirtualBox adapter configuration
verified on December 29, 2026.

Virtual machines are operated in stages according to available
host resources. Simultaneous operation of every VM is not required.

All security tests were performed in an authorized lab environment.
Private IP addresses and personal identifiers are intentionally omitted.

