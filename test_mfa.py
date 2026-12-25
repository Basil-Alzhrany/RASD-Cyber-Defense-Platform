import os
import secrets
import sqlite3
import tempfile
import pyotp

from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash

with tempfile.TemporaryDirectory() as tmp:
    os.environ["HOME"] = tmp

    import secure_app
    import mfa_service
    from auth_store import DB, ROOT

    assert Path(DB).resolve().is_relative_to(
        Path(tmp).resolve()
    )

    key_file = ROOT / "mfa.key"
    key_file.write_bytes(Fernet.generate_key())
    key_file.chmod(0o600)

    username = "qamfa"
    password = secrets.token_urlsafe(24)

    with sqlite3.connect(DB) as conn:
        uid = conn.execute(
            """INSERT INTO users
               (username,password_hash,role)
               VALUES (?,?,?)""",
            (username, generate_password_hash(password),
             "analyst")
        ).lastrowid

    app = secure_app.app
    app.config["TESTING"] = True

    client = app.test_client()
    old_session = app.test_client()

    def post(c, path, **data):
        with c.session_transaction() as s:
            data["csrf_token"] = s["csrf"]
        return c.post(path, data=data)

    def login(c, otp=""):
        c.get("/login")
        return post(
            c, "/login",
            username=username,
            password=password,
            otp=otp
        )

    assert login(client).status_code == 302
    assert login(old_session).status_code == 302
    print("Initial login: PASS")

    assert client.get("/security/mfa").status_code == 200

    assert post(
        client, "/security/mfa/setup",
        password=password
    ).status_code == 303

    with sqlite3.connect(DB) as conn:
        encrypted, enabled = conn.execute(
            """SELECT secret_encrypted, enabled
               FROM user_mfa WHERE user_id=?""",
            (uid,)
        ).fetchone()

    secret = mfa_service.decrypt_secret(encrypted)

    assert encrypted != secret.encode()
    assert enabled == 0
    print("Encrypted enrollment: PASS")

    qr = client.get("/security/mfa/qr")
    assert qr.status_code == 200
    assert qr.mimetype == "image/png"
    assert qr.headers["Cache-Control"] == "no-store"
    print("Secure QR generation: PASS")

    totp = pyotp.TOTP(secret)
    fixed_time = 1800000000

    with patch.object(
        mfa_service, "time",
        **{"time.return_value": fixed_time}
    ):
        assert post(
            client, "/security/mfa/confirm",
            otp=totp.at(fixed_time)
        ).status_code == 303

    print("MFA activation: PASS")

    assert client.get("/rasd").status_code == 302
    assert old_session.get("/rasd").status_code == 302
    print("Session revocation: PASS")

    fresh = app.test_client()

    with patch.object(
        mfa_service, "time",
        **{"time.return_value": fixed_time + 30}
    ):
        code = totp.at(fixed_time + 30)
        assert login(fresh, code).status_code == 302

    assert fresh.get("/rasd").status_code == 200
    print("Valid OTP authentication: PASS")

    assert fresh.get("/security/mfa/qr").status_code == 404
    print("QR protection after activation: PASS")

    assert post(
        fresh, "/security/mfa/setup",
        password=password
    ).status_code == 409
    print("MFA overwrite prevention: PASS")

    with sqlite3.connect(DB) as conn:
        with patch.object(
            mfa_service, "time",
            **{"time.return_value": fixed_time + 30}
        ):
            assert not mfa_service.verify_and_consume_otp(
                conn, uid, code
            )

    print("OTP replay prevention: PASS")

print("RASD MFA TEST: SUCCESS")
