import json
import sqlite3
import hashlib
from pathlib import Path

ROOT = Path.home() / "RASD-Live"
ROOT.mkdir(mode=0o700, exist_ok=True)

DB = ROOT / "history.sqlite3"

def connect():
    DB.touch(mode=0o600, exist_ok=True)
    con = sqlite3.connect(DB, timeout=10)
    con.execute("""
        CREATE TABLE IF NOT EXISTS evidence (
            kind TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            payload TEXT NOT NULL,
            PRIMARY KEY (kind, fingerprint)
        )
    """)
    con.execute("""
        CREATE INDEX IF NOT EXISTS evidence_time
        ON evidence(observed_at)
    """)
    con.commit()
    return con

def ingest(ids, firewall):
    con = connect()
    try:
        with con:
            for kind, records in [
                ("ids", ids),
                ("firewall", firewall)
            ]:
                for record in records:
                    payload = json.dumps(
                        record, sort_keys=True,
                        separators=(",", ":")
                    )
                    fingerprint = hashlib.sha256(
                        payload.encode()
                    ).hexdigest()

                    con.execute("""
                        INSERT OR IGNORE INTO evidence
                        VALUES (?, ?, ?, ?)
                    """, (
                        kind, fingerprint,
                        record["time"], payload
                    ))
    finally:
        con.close()

def counts():
    con = connect()
    try:
        return dict(con.execute("""
            SELECT kind, COUNT(*)
            FROM evidence GROUP BY kind
        """).fetchall())
    finally:
        con.close()

if __name__ == "__main__":
    con = connect()
    con.close()
    print("Database:", DB)
    print("Stored evidence:", counts())
    print("RASD DATABASE: READY")
