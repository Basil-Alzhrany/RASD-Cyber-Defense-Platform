import sqlite3
import secrets
import hashlib
import time
from contextlib import closing
from werkzeug.security import generate_password_hash
from auth_store import DB
from auth_service import audit
from login_limits import clear_account

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def issue_reset(username):
    username = username.strip()[:100]
    token = secrets.token_urlsafe(32)

    with closing(sqlite3.connect(DB, timeout=10)) as conn:
        conn.execute("BEGIN IMMEDIATE")

        user = conn.execute(
            "SELECT id FROM users WHERE username=? AND active=1",
            (username,)
        ).fetchone()

        if not user:
            return None

        now = int(time.time())

        conn.execute("""
            INSERT INTO password_reset_tokens
            (user_id, token_hash, issued_at, expires_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
            token_hash=excluded.token_hash,
            issued_at=excluded.issued_at,
            expires_at=excluded.expires_at
        """, (user[0], digest(token), now, now + 900))

        audit(conn, username, "RESET_ISSUED", None)
        conn.commit()

    return token

def reset_password(username, token, password, ip):
    username = username.strip()[:100]

    if len(token) != 43 or not 15 <= len(password) <= 128:
        return False

    with closing(sqlite3.connect(DB, timeout=10)) as conn:
        conn.execute("BEGIN IMMEDIATE")

        user = conn.execute("""
            SELECT u.id, t.token_hash, t.expires_at
            FROM users u
            JOIN password_reset_tokens t ON u.id=t.user_id
            WHERE u.username=? AND u.active=1
        """, (username,)).fetchone()

        valid = (
            user and user[2] > int(time.time())
            and secrets.compare_digest(user[1], digest(token))
        )

        if not valid:
            audit(conn, username, "RESET_FAILED", ip)
            conn.commit()
            return False

        hashed = generate_password_hash(password, method="scrypt")

        conn.execute("""
            UPDATE users SET password_hash=?,
            auth_version=auth_version+1 WHERE id=?
        """, (hashed, user[0]))

        conn.execute(
            "DELETE FROM password_reset_tokens WHERE user_id=?",
            (user[0],)
        )

        clear_account(conn, username)
        audit(conn, username, "PASSWORD_RESET", ip)
        conn.commit()

    return True
