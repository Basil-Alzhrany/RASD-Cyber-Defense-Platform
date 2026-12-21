import os
import json
import time
import subprocess
import tempfile
from pathlib import Path
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address, ip_network

from correlator import read_ids, read_firewall
from event_correlation import correlate
from incident_engine import build_incidents
from incident_context import enrich_incident
from incident_store import ingest
import fcntl

os.umask(0o077)

ROOT = Path.home() / "RASD-Live"
ROOT.mkdir(mode=0o700, exist_ok=True)
SNAPSHOT = ROOT / "snapshot.json"
START = datetime.now(timezone.utc)
LIMIT = 10000

NETWORKS = [
    ip_network(f"192.168.{n}.0/24")
    for n in (10, 20, 30, 40)
]

def now():
    return datetime.now(timezone.utc)

def run(*args):
    return subprocess.run(
        args, capture_output=True, text=True,
        check=True, timeout=10
    ).stdout

def container(image):
    ids = run(
        "docker", "ps", "-q",
        "--filter", f"ancestor={image}"
    ).split()
    if len(ids) != 1:
        raise RuntimeError(f"Unavailable: {image}")
    return ids[0]

def lab_ip(value):
    return any(ip_address(value) in n for n in NETWORKS)

def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

def publish(data):
    data.update({
        "mode": "live",
        "dataset": "RASD-Live",
        "session_started": START.isoformat(),
        "collected_at": now().isoformat()
    })
    temp = ROOT / "snapshot.tmp"
    temp.write_text(json.dumps(data, indent=2))
    temp.replace(SNAPSHOT)

def collect():
    cutoff = max(START, now() - timedelta(minutes=15))

    ids_container = container("enterprise-ids:1.0")
    fw_container = container("enterprise-firewall:1.0")

    if "suricata" not in run("docker", "top", ids_container).lower():
        raise RuntimeError("Suricata unavailable")

    rules = run("docker", "exec", fw_container,
                "iptables", "-S", "FORWARD")

    if "FW-BLOCK:" not in rules:
        raise RuntimeError("Firewall logging unavailable")

    raw_ids = run(
        "docker", "exec", ids_container,
        "tail", "-n", str(LIMIT),
        "/var/log/suricata/eve.json"
    )

    raw_fw = run(
        "journalctl", "-k", "--utc", "--no-pager",
        "-o", "short-iso-precise",
        "--since", cutoff.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "-n", str(LIMIT)
    )

    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        p = Path(folder)
        (p / "eve.json").write_text(raw_ids)
        (p / "firewall.log").write_text(
            "\n".join(
                line for line in raw_fw.splitlines()
                if "FW-BLOCK:" in line
            ) + "\n"
        )

        ids, ie = read_ids(p / "eve.json")
        fw, fe = read_firewall(p / "firewall.log")

    def recent(record):
        return (
            timestamp(record["time"]) >= cutoff
            and lab_ip(record["source"])
            and lab_ip(record["destination"])
        )

    ids = [r for r in ids if recent(r)]
    fw = [r for r in fw if recent(r)]

    ingest(ids, fw)
    events = correlate(ids, fw)

    incidents = [
        enrich_incident(i)
        for i in build_incidents(events)
    ]

    truncated = (
        len(raw_ids.splitlines()) >= LIMIT
        or len(raw_fw.splitlines()) >= LIMIT
    )

    publish({
        "status": "partial" if ie or fe or truncated else "ready",
        "window_start": cutoff.isoformat(),
        "sample_limit_reached": truncated,
        "summary": {
            "ids_alerts": len(ids),
            "firewall_records": len(fw),
            "total_events": len(events),
            "total_incidents": len(incidents),
            "matched_events": sum(i["matched"] for i in incidents),
            "unconfirmed_events": sum(i["unconfirmed"] for i in incidents),
            "firewall_only_events": sum(i["firewall_only"] for i in incidents)
        },
        "parse_errors": {"ids": ie, "firewall": fe},
        "incidents": incidents
    })

    print("LIVE:", len(ids), "IDS |",
          len(fw), "Firewall |",
          len(incidents), "Incidents", flush=True)

if __name__ == "__main__":
    import sys
    lock = (ROOT / "collector.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("Collector already running")

    try:
        while True:
            try:
                collect()
            except Exception as e:
                publish({
                    "status": "unavailable",
                    "message": "Live collection failed"
                })
                print("ERROR:", e, flush=True)

            if "--once" in sys.argv:
                break

            time.sleep(5)

    except KeyboardInterrupt:
        publish({
            "status": "unavailable",
            "message": "Collector stopped"
        })
        print("RASD Collector stopped")
