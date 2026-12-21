from flask import Blueprint, jsonify
from correlator import EVIDENCE, read_ids, read_firewall
from event_correlation import correlate
from incident_engine import build_incidents
from incident_context import enrich_incident

rasd = Blueprint("rasd", __name__)

@rasd.route("/api/incidents")
def incidents_api():
    try:
        ids, ie = read_ids(EVIDENCE / "eve.json")
        fw, fe = read_firewall(EVIDENCE / "firewall.log")

        events = correlate(ids, fw)
        incidents = [
            enrich_incident(i)
            for i in build_incidents(events)
        ]

        return jsonify({
            "status": "partial" if ie or fe else "ready",
            "mode": "archive",
            "dataset": EVIDENCE.name,
            "summary": {
                "ids_alerts": len(ids),
                "firewall_records": len(fw),
                "total_events": len(events),
                "total_incidents": len(incidents),
                "matched_events": sum(i["matched"] for i in incidents),
                "unconfirmed_events": sum(i["unconfirmed"] for i in incidents),
                "firewall_only_events": sum(i["firewall_only"] for i in incidents)
            },
            "parse_errors": {
                "ids": ie,
                "firewall": fe
            },
            "incidents": incidents
        })

    except (OSError, ValueError, KeyError, TypeError):
        return jsonify({
            "status": "unavailable",
            "message": "Evidence processing failed"
        }), 503


# RASD Live API
import json
from pathlib import Path
from datetime import datetime, timezone

@rasd.route("/api/live/incidents")
def live_incidents():
    try:
        path = Path.home() / "RASD-Live" / "snapshot.json"
        data = json.loads(path.read_text())

        collected = datetime.fromisoformat(data["collected_at"])
        age = (datetime.now(timezone.utc) - collected).total_seconds()

        if not 0 <= age <= 20:
            raise ValueError("Stale snapshot")

        if data["status"] not in ("ready", "partial"):
            raise ValueError("Collector unavailable")

        response = jsonify(data)
        response.headers["Cache-Control"] = "no-store"
        return response

    except (OSError, ValueError, KeyError, TypeError):
        response = jsonify({
            "status": "unavailable",
            "mode": "live",
            "message": "Live collector unavailable or stale"
        })
        response.headers["Cache-Control"] = "no-store"
        return response, 503


# RASD Persistent History API
import sqlite3
import hashlib
from incident_store import DB

@rasd.route("/api/history/incidents")
def history_incidents():
    try:
        con = sqlite3.connect(
            DB.as_uri() + "?mode=ro",
            uri=True, timeout=10
        )

        try:
            rows = con.execute("""
                SELECT kind, fingerprint, payload
                FROM evidence
                ORDER BY observed_at
                LIMIT 50001
            """).fetchall()
        finally:
            con.close()

        if len(rows) > 50000:
            raise ValueError("History query limit exceeded")

        ids, fw = [], []

        for kind, fingerprint, payload in rows:
            if hashlib.sha256(payload.encode()).hexdigest() != fingerprint:
                raise ValueError("Evidence integrity check failed")

            record = json.loads(payload)

            if kind == "ids":
                ids.append(record)
            elif kind == "firewall":
                fw.append(record)

        events = correlate(ids, fw)

        incidents = [
            enrich_incident(i)
            for i in build_incidents(events)
        ]

        response = jsonify({
            "status": "ready",
            "mode": "history",
            "dataset": "RASD-Persistent-History",
            "summary": {
                "ids_alerts": len(ids),
                "firewall_records": len(fw),
                "total_events": len(events),
                "total_incidents": len(incidents),
                "matched_events": sum(i["matched"] for i in incidents),
                "unconfirmed_events": sum(i["unconfirmed"] for i in incidents),
                "firewall_only_events": sum(i["firewall_only"] for i in incidents)
            },
            "parse_errors": {"ids": 0, "firewall": 0},
            "incidents": incidents
        })

        response.headers["Cache-Control"] = "no-store"
        return response

    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        return jsonify({
            "status": "unavailable",
            "mode": "history",
            "message": "History unavailable"
        }), 503
