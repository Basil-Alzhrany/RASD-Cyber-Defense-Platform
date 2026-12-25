import sqlite3
import os
from pathlib import Path
from contextlib import closing

ROOT = Path.home() / "RASD-Auth"
DB = ROOT / "auth.sqlite3"

def initialize():
    ROOT.mkdir(mode=0o700, exist_ok=True)
    ROOT.chmod(0o700)

    with closing(sqlite3.connect(DB)) as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
                CHECK(role IN ('admin', 'analyst')),
            active INTEGER NOT NULL DEFAULT 1
                CHECK(active IN (0, 1)),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            last_login TEXT
        );


        CREATE TABLE IF NOT EXISTS login_limits (
            scope TEXT PRIMARY KEY,
            failures INTEGER NOT NULL DEFAULT 0,
            window_start INTEGER NOT NULL,
            locked_until INTEGER NOT NULL DEFAULT 0
        );


        CREATE TABLE IF NOT EXISTS password_reset_tokens (
            user_id INTEGER PRIMARY KEY,
            token_hash TEXT NOT NULL UNIQUE,
            issued_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS user_mfa (
            user_id INTEGER PRIMARY KEY,
            secret_encrypted BLOB NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0
                CHECK(enabled IN (0,1)),
            last_used_step INTEGER NOT NULL DEFAULT -1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            enabled_at TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY,
            username TEXT,
            action TEXT NOT NULL,
            ip_address TEXT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """)
        columns = {
            row[1] for row in conn.execute("PRAGMA table_info(users)")
        }

        if "auth_version" not in columns:
            conn.execute(
                "ALTER TABLE users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 1"
            )

        conn.commit()

    os.chmod(DB, 0o600)

    from cryptography.fernet import Fernet

    key_file = ROOT / "mfa.key"

    with closing(sqlite3.connect(DB)) as conn:
        conn.execute("BEGIN IMMEDIATE")

        if not key_file.exists():
            existing = conn.execute(
                "SELECT 1 FROM user_mfa LIMIT 1"
            ).fetchone()

            if existing:
                raise RuntimeError(
                    "MFA key missing: restore original key"
                )

            fd = os.open(
                key_file,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600
            )

            with os.fdopen(fd, "wb") as f:
                f.write(Fernet.generate_key())
                f.flush()
                os.fsync(f.fileno())

        key_file.chmod(0o600)
        Fernet(key_file.read_bytes())
        conn.commit()

if __name__ == "__main__":
    initialize()
    print("Database:", DB)
    print("RASD AUTH DATABASE: READY")
