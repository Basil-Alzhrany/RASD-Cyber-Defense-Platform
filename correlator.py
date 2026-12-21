import json
import re
from pathlib import Path
from datetime import datetime, timezone

EVIDENCE = Path.home() / "Enterprise-Security-Evidence/DMZ-2026-12-21"
CUSTOM_SIDS = {1000001, 1000002, 1000003}


def normalize_time(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Missing timezone")
    return dt.astimezone(timezone.utc)


def read_ids(path):
    events = []
    errors = 0

    with open(path) as f:
        for line in f:
            try:
                e = json.loads(line)
                a = e.get("alert", {})

                if e.get("event_type") != "alert":
                    continue

                if a.get("signature_id") not in CUSTOM_SIDS:
                    continue

                events.append({
                    "time": normalize_time(e["timestamp"]).isoformat(),
                    "source": e["src_ip"],
                    "destination": e["dest_ip"],
                    "protocol": e["proto"],
                    "source_port": e.get("src_port"),
                    "destination_port": e.get("dest_port"),
                    "signature_id": a["signature_id"],
                    "signature": a["signature"],
                    "severity": a.get("severity"),
                    "flow_id": e.get("flow_id")
                })

            except (ValueError, KeyError, TypeError):
                errors += 1

    return events, errors


def read_firewall(path):
    events = []
    errors = 0

    with open(path) as f:
        for line in f:
            if "FW-BLOCK:" not in line:
                continue

            try:
                fields = dict(re.findall(r"\b([A-Z]+)=(\S+)", line))

                events.append({
                    "time": normalize_time(line.split()[0]).isoformat(),
                    "source": fields["SRC"],
                    "destination": fields["DST"],
                    "protocol": fields["PROTO"],
                    "source_port": int(fields["SPT"]) if "SPT" in fields else None,
                    "destination_port": int(fields["DPT"]) if "DPT" in fields else None,
                    "reason": "DMZ-IN" if "DMZ-IN" in line else
                              "DMZ-OUT" if "DMZ-OUT" in line else "FW-BLOCK"
                })

            except (ValueError, KeyError, TypeError):
                errors += 1

    return events, errors
