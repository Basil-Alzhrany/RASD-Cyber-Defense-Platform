from collections import defaultdict
from correlator import normalize_time

EXPECTED_REASON = {
    1000001: "FW-BLOCK",
    1000002: "DMZ-IN",
    1000003: "DMZ-IN"
}


def event_key(e):
    return (
        e["source"],
        e["destination"],
        e["protocol"].upper(),
        e["source_port"],
        e["destination_port"]
    )


def correlate(ids, firewall, window_ms=500):
    index = defaultdict(list)

    for j, event in enumerate(firewall):
        index[event_key(event)].append(j)

    candidates = []

    for i, alert in enumerate(ids):
        alert_time = normalize_time(alert["time"])

        for j in index.get(event_key(alert), []):
            record = firewall[j]

            if EXPECTED_REASON.get(alert["signature_id"]) != record["reason"]:
                continue

            delta = abs(
                (alert_time - normalize_time(record["time"])).total_seconds()
            ) * 1000

            if delta <= window_ms:
                candidates.append((delta, i, j))

    matches = {}
    used = set()

    for delta, i, j in sorted(candidates):
        if i not in matches and j not in used:
            matches[i] = (j, delta)
            used.add(j)

    results = []

    for i, alert in enumerate(ids):
        if i in matches:
            j, delta = matches[i]
            results.append({
                "status": "DETECTED_AND_BLOCKED",
                "time": alert["time"],
                "ids": alert,
                "firewall": firewall[j],
                "difference_ms": round(delta, 3)
            })
        else:
            results.append({
                "status": "DETECTED_UNCONFIRMED",
                "time": alert["time"],
                "ids": alert,
                "firewall": None,
                "difference_ms": None
            })

    for j, record in enumerate(firewall):
        if j not in used:
            results.append({
                "status": "FIREWALL_ONLY",
                "time": record["time"],
                "ids": None,
                "firewall": record,
                "difference_ms": None
            })

    return sorted(results, key=lambda x: x["time"], reverse=True)
