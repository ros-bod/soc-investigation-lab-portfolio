#!/usr/bin/env python3
import json
import sys
import os
import ipaddress
import shutil
import hashlib
os.umask(0o027)

if len(sys.argv) < 2:
    print("ERROR: alert JSON path is required", file=sys.stderr)
    sys.exit(2)

alert_file = sys.argv[1]

import os
if not os.path.isfile(alert_file):
    print(f"ERROR: alert file not found: {alert_file}", file=sys.stderr)
    sys.exit(3)

try:
    with open(alert_file, "r", encoding="utf-8") as f:
        a = json.load(f)
except json.JSONDecodeError as e:
    print(f"ERROR: invalid JSON: {e}", file=sys.stderr)
    sys.exit(4)

required = {
    "timestamp": a.get("timestamp"),
    "agent.id": a.get("agent", {}).get("id"),
    "agent.name": a.get("agent", {}).get("name"),
    "rule.id": a.get("rule", {}).get("id"),
    "rule.level": a.get("rule", {}).get("level"),
}

missing = [k for k, v in required.items() if v is None or v == ""]

if missing:
    print(
        "ERROR: missing required Wazuh alert fields: " + ", ".join(missing),
        file=sys.stderr
    )
    sys.exit(5)

w = a.get("data", {}).get("win", {})
e = w.get("eventdata", {})
s = w.get("system", {})

inventory_file = "/var/ossec/etc/custom-soc-pipeline/asset-inventory.json"

try:
    with open(inventory_file, "r", encoding="utf-8") as f:
        inventory = json.load(f)
    inventory_status = "OK"
except (OSError, json.JSONDecodeError) as exc:
    inventory = {}
    inventory_status = f"ERROR: {type(exc).__name__}"

agent_id = a.get("agent", {}).get("id")
source_ip = e.get("ipAddress")

agent_asset = inventory.get("agents", {}).get(agent_id)
source_asset = inventory.get("sources", {}).get(source_ip)

rule_context_file = "/var/ossec/etc/custom-soc-pipeline/rule-context.json"

try:
    with open(rule_context_file, "r", encoding="utf-8") as f:
        rule_context_map = json.load(f)
    rule_context_status = "OK"
except (OSError, json.JSONDecodeError) as exc:
    rule_context_map = {}
    rule_context_status = f"ERROR: {type(exc).__name__}"

rule_id = str(a.get("rule", {}).get("id"))
rule_context = rule_context_map.get(rule_id)

rfc1918_nets = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

documentation_nets = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]

ip_scope = "UNKNOWN"

if source_ip:
    try:
        ip_obj = ipaddress.ip_address(source_ip)

        if ip_obj.is_loopback:
            ip_scope = "LOOPBACK"
        elif ip_obj.version == 4 and any(ip_obj in n for n in documentation_nets):
            ip_scope = "DOCUMENTATION"
        elif ip_obj.version == 4 and any(ip_obj in n for n in rfc1918_nets):
            ip_scope = "RFC1918_PRIVATE"
        elif ip_obj.is_link_local:
            ip_scope = "LINK_LOCAL"
        elif ip_obj.is_global:
            ip_scope = "GLOBAL"
        else:
            ip_scope = "SPECIAL"
    except ValueError:
        ip_scope = "INVALID"

activity_map = {
    "100110": "AUTH_FAILURE_BURST",
    "100120": "AUTH_SUCCESS_AFTER_FAILURES",
    "100122": "SMB_ACCESS_AFTER_SUSPICIOUS_AUTH",
}

sequence_map = {
    "100110": 1,
    "100120": 2,
    "100122": 3,
}

rule_id = str(a.get("rule", {}).get("id"))
rule_level = a.get("rule", {}).get("level")

if rule_level <= 4:
    severity = "LOW"
elif rule_level <= 7:
    severity = "MEDIUM"
elif rule_level <= 11:
    severity = "HIGH"
else:
    severity = "CRITICAL"

case = {
    "schema_version": "1.0",
    "activity_type": activity_map.get(rule_id, "UNCLASSIFIED"),
    "sequence_stage": sequence_map.get(rule_id),
    "severity": severity,
    "timestamp": a.get("timestamp"),
    "agent_id": a.get("agent", {}).get("id"),
    "agent_name": a.get("agent", {}).get("name"),
    "rule_id": str(a.get("rule", {}).get("id")),
    "rule_level": a.get("rule", {}).get("level"),
    "rule_description": a.get("rule", {}).get("description"),
    "rule_groups": a.get("rule", {}).get("groups", []),
    "mitre": a.get("rule", {}).get("mitre"),
    "event_id": s.get("eventID"),
    "user": e.get("targetUserName") or e.get("subjectUserName"),
    "source_ip": e.get("ipAddress"),
    "logon_type": e.get("logonType"),
    "logon_id": (
        e.get("targetLogonId") or
        e.get("subjectLogonId")
    ),
    "enrichment": {
        "agent_known": agent_asset is not None,
        "agent": agent_asset,
        "source_known": source_asset is not None,
        "source": source_asset,
        "source_ip_scope": ip_scope,
        "inventory_status": inventory_status,
        "rule_context_status": rule_context_status,
        "rule_context_known": rule_context is not None,
        "rule_context": rule_context
    },
    "correlation": {
        "agent_id": a.get("agent", {}).get("id"),
        "user": e.get("targetUserName") or e.get("subjectUserName"),
        "source_ip": e.get("ipAddress"),
        "logon_id": (
            e.get("targetLogonId") or
            e.get("subjectLogonId")
        )
    },
    "status": "PENDING_ANALYST_REVIEW"
}

case_dir = "/var/ossec/logs/custom-soc-pipeline"

safe_ts = (
    str(case["timestamp"])
    .replace(":", "")
    .replace("+", "_")
)

case_id = f"{case['rule_id']}-{case['agent_id']}-{safe_ts}"
case["case_id"] = case_id

case_file = os.path.join(
    case_dir,
    f"case-{case_id}.json"
)

case_payload = json.dumps(case, indent=2, ensure_ascii=False) + "\n"
case_created = True
try:
    with open(case_file, "x", encoding="utf-8") as f:
        f.write(case_payload)
except FileExistsError:
    case_created = False
    with open(case_file, "r", encoding="utf-8") as f:
        existing_payload = f.read()
    if existing_payload != case_payload:
        raise SystemExit("ERROR: CASE_ID COLLISION")

package_dir = os.path.join(
    case_dir,
    "packages",
    case_id
)

package_complete = os.path.isfile(os.path.join(package_dir, "SHA256SUMS"))
if not case_created and package_complete:
    raise SystemExit(0)
os.makedirs(package_dir, exist_ok=True)

shutil.copyfile(
    case_file,
    os.path.join(package_dir, "case.json")
)

shutil.copyfile(
    alert_file,
    os.path.join(package_dir, "raw-alert.json")
)

manifest_path = os.path.join(package_dir, "manifest.txt")

with open(manifest_path, "w", encoding="utf-8") as f:
    f.write("SOC Investigation Lab — Evidence Package\n\n")
    f.write(f"Case ID: {case_id}\n")
    f.write(f"Rule ID: {case['rule_id']}\n")
    f.write(f"Rule Level: {case['rule_level']}\n")
    f.write(f"Activity: {case['activity_type']}\n")
    f.write(f"Severity: {case['severity']}\n")
    f.write(f"Endpoint: {case['agent_name']}\n")
    f.write(f"Agent ID: {case['agent_id']}\n")
    f.write(f"User: {case['user']}\n")
    f.write(f"Source IP: {case['source_ip']}\n")
    f.write(f"Status: {case['status']}\n")

provenance_path = os.path.join(package_dir, "provenance.txt")

with open(provenance_path, "w", encoding="utf-8") as f:
    f.write("SOC Investigation Lab — Evidence Provenance\n\n")
    f.write(f"Case ID: {case_id}\n")
    f.write("Evidence Source: Wazuh Integrator JSON input\n")
    f.write(f"Alert Timestamp: {case['timestamp']}\n")
    f.write(f"Agent ID: {case['agent_id']}\n")
    f.write(f"Rule ID: {case['rule_id']}\n")
    f.write(f"Event ID: {case['event_id']}\n")
    f.write(f"User: {case['user']}\n")
    f.write(f"Source IP: {case['source_ip']}\n\n")
    f.write("Evidence Handling:\n")
    f.write("- Input alert copied to raw-alert.json.\n")
    f.write("- Normalized analyst view stored in case.json.\n")
    f.write("- Original input alert was not modified by the pipeline.\n")

timeline_name = None
previous_output = a.get("previous_output")

if isinstance(previous_output, str) and previous_output.strip():
    timeline_rows = []

    for line in previous_output.splitlines():
        try:
            prev = json.loads(line)
        except json.JSONDecodeError:
            continue

        pw = prev.get("win", {})
        ps = pw.get("system", {})
        pe = pw.get("eventdata", {})

        timeline_rows.append([
            ps.get("systemTime"),
            ps.get("eventID"),
            pe.get("targetUserName"),
            pe.get("ipAddress"),
            pe.get("ipPort"),
            pe.get("logonType"),
            "PREVIOUS"
        ])

    timeline_rows.sort(key=lambda row: str(row[0]))

    timeline_rows.append([
        case.get("timestamp"),
        case.get("event_id"),
        case.get("user"),
        case.get("source_ip"),
        e.get("ipPort"),
        case.get("logon_type"),
        "TRIGGER"
    ])

    timeline_name = "auth-timeline.tsv"
    timeline_path = os.path.join(package_dir, timeline_name)

    with open(timeline_path, "w", encoding="utf-8") as f:
        for row in timeline_rows:
            f.write("\t".join("" if v is None else str(v) for v in row) + "\n")

hash_files = [
    "case.json",
    "raw-alert.json",
    "manifest.txt",
    "provenance.txt"
]

if timeline_name:
    hash_files.append(timeline_name)

with open(
    os.path.join(package_dir, "SHA256SUMS"),
    "w",
    encoding="utf-8"
) as manifest:
    for name in hash_files:
        path = os.path.join(package_dir, name)

        with open(path, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()

        manifest.write(f"{digest}  {name}\n")

print(json.dumps(case, indent=2, ensure_ascii=False))
print(f"CASE_FILE={case_file}", file=sys.stderr)
