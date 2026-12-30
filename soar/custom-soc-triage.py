#!/usr/bin/env python3
import json
import sys
import os
os.umask(0o027)
import hashlib
from pathlib import Path

triage_dir = Path("/var/ossec/logs/custom-soc-pipeline/triage")
triage_dir.mkdir(parents=True, exist_ok=True)
incident=json.load(open(sys.argv[1],encoding="utf-8"))
policy=json.load(open(sys.argv[2],encoding="utf-8"))

fallback={
    "priority":"UNASSIGNED",
    "decision":"REVIEW",
    "action_mode":"HUMAN_APPROVAL_REQUIRED"
}

incident["triage"]=policy.get(incident.get("severity"),fallback)

triage_payload = json.dumps(incident,indent=2) + "\n"
out = triage_dir / ("triage-" + incident["correlation_id"] + ".json")
triage_created = True
try:
    with open(out, "x", encoding="utf-8") as f:
        f.write(triage_payload)
except FileExistsError:
    triage_created = False
if not triage_created:
    existing_payload = out.read_text(encoding="utf-8")
    if existing_payload != triage_payload:
        raise SystemExit("ERROR: TRIAGE_ID COLLISION")
digest = hashlib.sha256(out.read_bytes()).hexdigest()
sidecar = out.with_suffix(".json.sha256")
sidecar_payload = f"{digest}  {out}\n"
try:
    with open(sidecar, "x", encoding="utf-8") as f:
        f.write(sidecar_payload)
except FileExistsError:
    if sidecar.read_text(encoding="utf-8") != sidecar_payload:
        raise SystemExit("ERROR: TRIAGE SIDECAR COLLISION")
print(json.dumps(incident,indent=2))
