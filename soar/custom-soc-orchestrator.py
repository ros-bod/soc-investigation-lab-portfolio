#!/usr/bin/env python3
import subprocess
import sys
import json
from pathlib import Path

if len(sys.argv) < 2:
    print("ERROR: case directory required", file=sys.stderr)
    sys.exit(2)

case_dir = Path(sys.argv[1])
if not case_dir.is_dir():
    print("ERROR: case directory not found", file=sys.stderr)
    sys.exit(2)
correlator = "/var/ossec/integrations/custom-soc-correlator.py"
triage = "/var/ossec/integrations/custom-soc-triage.py"
policy = "/var/ossec/etc/custom-soc-pipeline/triage-policy.json"

corr = subprocess.run(
    [correlator, str(case_dir)],
    capture_output=True,
    text=True
)

if corr.returncode != 0:
    print(corr.stderr.strip() or corr.stdout.strip(), file=sys.stderr)
    sys.exit(corr.returncode)

corr_out = corr.stdout.strip()

if corr_out == "NO CORRELATED CHAIN FOUND":
    print(corr_out)
    sys.exit(0)

try:
    incident = json.loads(corr_out)
except json.JSONDecodeError:
    print("ERROR: invalid correlator JSON", file=sys.stderr)
    sys.exit(1)

correlation_id = incident["correlation_id"]

incident_path = Path(
    f"/var/ossec/logs/custom-soc-pipeline/incidents/incident-{correlation_id}.json"
)

if not incident_path.is_file():
    print("ERROR: correlated incident artifact missing", file=sys.stderr)
    sys.exit(1)

tri = subprocess.run(
    [triage, str(incident_path), policy],
    capture_output=True,
    text=True
)

if tri.returncode != 0:
    print(tri.stderr.strip() or tri.stdout.strip(), file=sys.stderr)
    sys.exit(tri.returncode)

tri_out = tri.stdout.strip()

try:
    triaged = json.loads(tri_out)
except json.JSONDecodeError:
    print("ERROR: invalid triage JSON", file=sys.stderr)
    sys.exit(1)

triage_path = Path(
    f"/var/ossec/logs/custom-soc-pipeline/triage/triage-{correlation_id}.json"
)

if not triage_path.is_file():
    print("ERROR: triage artifact missing", file=sys.stderr)
    sys.exit(1)

if triaged.get("correlation_id") != correlation_id:
    print("ERROR: correlation ID mismatch", file=sys.stderr)
    sys.exit(1)

result = {
    "correlation_id": correlation_id,
    "severity": triaged["severity"],
    "priority": triaged["triage"]["priority"],
    "decision": triaged["triage"]["decision"],
    "action_mode": triaged["triage"]["action_mode"]
}

print(json.dumps(result, indent=2))
