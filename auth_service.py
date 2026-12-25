from mfa_service import is_mfa_enabled, verify_and_consume_otp
import sqlite3
import secrets
import time
from contextlib import closing
from werkzeug.security import check_password_hash, generate_password_hash
from auth_store import DB
from login_limits import check_wait, record_failure, clear_account

DUMMY_HASH = generate_password_hash(
    secrets.token_hex(32), method="scrypt"
)

class LoginThrottled(Exception):
    def __init__(self, retry_after):
        self.retry_after = retry_after
        super().__init__("Login temporarily restricted")

def audit(conn, username, action, ip):
    conn.execute(
        """INSERT INTO audit_log
           (username, action, ip_address)
           VALUES (?, ?, ?)""",
        (username, action, ip)
    )

def authenticate(username, password, ip_address, otp=""):
    username = username.strip()[:100]

    with closing(sqlite3.connect(DB, timeout=10)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN IMMEDIATE")
        now = int(time.time())

        wait = check_wait(conn, username, ip_address, now)

        if wait:
            audit(conn, username, "LOGIN_BLOCKED", ip_address)
            conn.commit()
            raise LoginThrottled(wait)

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        stored = user["password_hash"] if user else DUMMY_HASH
        valid = check_password_hash(stored, password)

        if user and valid and user["active"]:
            if is_mfa_enabled(conn, user["id"]):
                valid = verify_and_consume_otp(conn, user["id"], otp)

        if not user or not valid or not user["active"]:
            wait, delay = record_failure(
                conn, username, ip_address, now
            )

            audit(conn, username, "LOGIN_FAILED", ip_address)

            if wait:
                audit(conn, username, "LOGIN_LOCKED", ip_address)

            conn.commit()

            if delay:
                time.sleep(delay)

            if wait:
                raise LoginThrottled(wait)

            return None

        clear_account(conn, username)

        conn.execute(
            "UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE id=?",
            (user["id"],)
        )

        audit(conn, user["username"], "LOGIN_SUCCESS", ip_address)
        conn.commit()

        return {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "auth_version": user["auth_version"]
        }
