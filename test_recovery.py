import sqlite3
import secrets
import tempfile
from pathlib import Path
from unittest.mock import patch
from werkzeug.security import generate_password_hash

import auth_service
import reset_service
import secure_app

with tempfile.TemporaryDirectory() as tmp:
    db = Path(tmp) / "test.sqlite3"
    old = secrets.token_urlsafe(24)
    new = secrets.token_urlsafe(24)
    name = "qauser"

    with sqlite3.connect(auth_service.DB) as src:
        with sqlite3.connect(db) as dst:
            for table in ("users", "audit_log", "login_limits",
                          "password_reset_tokens", "user_mfa"):
                dst.execute(src.execute(
                    "SELECT sql FROM sqlite_master WHERE name=?",
                    (table,)
                ).fetchone()[0])

            dst.execute(
                "INSERT INTO users (username,password_hash,role) VALUES (?,?,?)",
                (name, generate_password_hash(old), "analyst")
            )

    with patch.object(auth_service, "DB", db), \
         patch.object(reset_service, "DB", db), \
         patch.object(secure_app, "DB", db):

        active = secure_app.app.test_client()
        recovery = secure_app.app.test_client()

        def post(client, path, **data):
            assert client.get(path).status_code == 200
            with client.session_transaction() as s:
                data["csrf_token"] = s["csrf"]
            return client.post(path, data=data)

        def recover(token, confirm=new):
            return post(
                recovery, "/forgot-password",
                username=name, token=token,
                password=new, confirm=confirm
            )

        assert post(active, "/login", username=name,
                    password=old).status_code == 302

        assert active.get("/rasd").status_code == 200

        expired = reset_service.issue_reset(name)

        with sqlite3.connect(db) as conn:
            conn.execute(
                "UPDATE password_reset_tokens SET expires_at=0"
            )

        assert recover(expired).status_code == 400
        print("Expired token: PASS")

        token = reset_service.issue_reset(name)

        assert recover(secrets.token_urlsafe(32)).status_code == 400
        print("Invalid token: PASS")

        assert recover(token, old).status_code == 400
        print("Password confirmation: PASS")

        assert recover(token).status_code == 303
        print("Password reset: PASS")

        assert recover(token).status_code == 400
        print("Token reuse prevention: PASS")

        assert active.get("/api/history/incidents").status_code == 401
        print("Old session revocation: PASS")

        assert post(recovery, "/login", username=name,
                    password=old).status_code == 401
        assert post(recovery, "/login", username=name,
                    password=new).status_code == 302
        print("New password authentication: PASS")

        for i in range(5):
            assert recover(token).status_code == 400

        assert recover(token).status_code == 429
        print("Recovery rate limit: PASS")

print("RASD PASSWORD RECOVERY TEST: SUCCESS")
