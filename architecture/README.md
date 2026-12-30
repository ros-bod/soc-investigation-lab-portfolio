# SOC Investigation Lab — Architecture

## Overview

A virtualized SOC home lab designed to practice security monitoring,
incident investigation, detection engineering, network security,
identity security, threat intelligence, and incident response.

## Network Topology

```mermaid
flowchart TB
    R["Home Router / Gateway"]
    L["Shared Physical LAN"]
    R --- L

    L --- H["Windows 11 Host"]
    L --- P["Windows 10 Laptop"]

    subgraph V["Oracle VirtualBox - on Windows 11 Host"]
        K["Kali_SOC"]
        F["pfSense"]
        W["SOC01 Wazuh"]
        I["intnet"]
        C["soc-cti"]
        D["DC01"]
        E["Windows 10 VM"]
        M["SOC02 MISP"]
        N["VirtualBox NAT"]

        F --- I
        I --- D
        I --- E
        W --- C
        C --- M
        M --- N
    end

    L ---|Bridged| K
    L ---|Bridged WAN| F
    L ---|Bridged| W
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

