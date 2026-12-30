#!/usr/bin/env python3
import json
import hashlib
import os
os.umask(0o027)
import sys
from pathlib import Path
from datetime import datetime

case_dir = Path(sys.argv[1])
incident_dir = Path("/var/ossec/logs/custom-soc-pipeline/incidents")
incident_dir.mkdir(parents=True, exist_ok=True)

cases = []

for path in case_dir.glob("case-*.json"):
    with open(path, encoding="utf-8") as f:
        case = json.load(f)

    case["_path"] = str(path)
    case["_time"] = datetime.strptime(
        case["timestamp"],
        "%Y-%m-%dT%H:%M:%S.%f%z"
    )

    cases.append(case)

cases.sort(key=lambda x: x["_time"])

for c1 in cases:
    if c1.get("sequence_stage") != 1:
        continue

    for c2 in cases:
        if c2.get("sequence_stage") != 2:
            continue

        if c2["agent_id"] != c1["agent_id"]:
            continue
        if c2["user"] != c1["user"]:
            continue
        if c2["source_ip"] != c1["source_ip"]:
            continue

        gap12 = (c2["_time"] - c1["_time"]).total_seconds()

        if not 0 <= gap12 <= 120:
            continue

        for c3 in cases:
            if c3.get("sequence_stage") != 3:
                continue

            if c3["agent_id"] != c2["agent_id"]:
                continue
            if c3["user"] != c2["user"]:
                continue
            if c3["source_ip"] != c2["source_ip"]:
                continue

            gap23 = (c3["_time"] - c2["_time"]).total_seconds()

            if not 0 <= gap23 <= 120:
                continue

            if c2.get("logon_id") in (None, "0x0"):
                continue

            if c2.get("logon_id") != c3.get("logon_id"):
                continue

            incident = {
                "correlation_id":
                    f"CHAIN-{c1['agent_id']}-{c2['logon_id']}",
                "status": "CORRELATED",
                "severity": "CRITICAL",
                "agent_id": c1["agent_id"],
                "agent_name": c1["agent_name"],
                "user": c1["user"],
                "source_ip": c1["source_ip"],
                "logon_id": c2["logon_id"],
                "stage1_to_stage2_seconds": gap12,
                "stage2_to_stage3_seconds": gap23,
                "stages": [
                    c1["case_id"],
                    c2["case_id"],
                    c3["case_id"]
                ]
           }  
            incident_payload = json.dumps(incident, indent=2) + "\n"
            incident_path = incident_dir / ("incident-" + incident["correlation_id"] + ".json")
            incident_created = True
            try:
                with open(incident_path, "x", encoding="utf-8") as f:
                    f.write(incident_payload)
            except FileExistsError:
                incident_created = False
            if not incident_created:
                existing_payload = incident_path.read_text(encoding="utf-8")
                if existing_payload != incident_payload:
                    raise SystemExit("ERROR: CORRELATION_ID COLLISION")
            digest = hashlib.sha256(incident_path.read_bytes()).hexdigest()
            sidecar = incident_path.with_suffix(".json.sha256")
            sidecar_payload = f"{digest}  {incident_path}\n"
            try:
                with open(sidecar, "x", encoding="utf-8") as f:
                    f.write(sidecar_payload)
            except FileExistsError:
                if sidecar.read_text(encoding="utf-8") != sidecar_payload:
                    raise SystemExit("ERROR: SIDECAR COLLISION")
            print(json.dumps(incident, indent=2))
            raise SystemExit(0)

print("NO CORRELATED CHAIN FOUND")
