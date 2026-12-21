from collections import Counter
from hashlib import sha256
from correlator import normalize_time


def build_incidents(results, gap_seconds=60):
    active = {}
    incidents = []

    for item in sorted(results, key=lambda x: x["time"]):
        e = item["ids"] or item["firewall"]
        key = (
            e["source"],
            e["destination"],
            e["protocol"],
            e["destination_port"]
        )

        current = active.get(key)

        if current is None or (
            normalize_time(item["time"]) -
            normalize_time(current["last_seen"])
        ).total_seconds() > gap_seconds:

            identity = repr(key) + item["time"]

            current = {
                "incident_id": sha256(identity.encode()).hexdigest()[:12],
                "source": e["source"],
                "destination": e["destination"],
                "protocol": e["protocol"],
                "destination_port": e["destination_port"],
                "first_seen": item["time"],
                "last_seen": item["time"],
                "events": []
            }

            active[key] = current
            incidents.append(current)

        current["last_seen"] = item["time"]
        current["events"].append(item)

    for incident in incidents:
        counts = Counter(e["status"] for e in incident["events"])
        incident["matched"] = counts["DETECTED_AND_BLOCKED"]
        incident["unconfirmed"] = counts["DETECTED_UNCONFIRMED"]
        incident["firewall_only"] = counts["FIREWALL_ONLY"]
        incident["total_events"] = len(incident["events"])

        incident["status"] = (
            "CORRELATED" if incident["matched"] else
            "UNMATCHED_BOTH" if incident["unconfirmed"] and incident["firewall_only"] else
            "FIREWALL_ONLY" if incident["firewall_only"] else
            "DETECTED_UNCONFIRMED"
        )

    return sorted(incidents, key=lambda x: x["last_seen"], reverse=True)
