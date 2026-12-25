
import io
import re
import time
import pyotp
import qrcode
from cryptography.fernet import Fernet
from auth_store import ROOT

KEY_FILE = ROOT / "mfa.key"

def cipher():
    return Fernet(KEY_FILE.read_bytes())

def generate_secret():
    return pyotp.random_base32()

def encrypt_secret(secret):
    return cipher().encrypt(secret.encode())

def decrypt_secret(encrypted):
    return cipher().decrypt(encrypted).decode()

def generate_qr(username, secret):
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="RASD"
    )
    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()

def matching_step(secret, code):
    if not re.fullmatch(r"[0-9]{6}", code):
        return None

    now = int(time.time())
    totp = pyotp.TOTP(secret)

    if totp.verify(code, for_time=now, valid_window=0):
        return now // totp.interval

    return None


def is_mfa_enabled(conn, user_id):
    row = conn.execute(
        "SELECT enabled FROM user_mfa WHERE user_id = ?",
        (user_id,)
    ).fetchone()
    return bool(row and row[0] == 1)


def verify_and_consume_otp(conn, user_id, code):
    row = conn.execute(
        """SELECT secret_encrypted, last_used_step
           FROM user_mfa
           WHERE user_id = ? AND enabled = 1""",
        (user_id,)
    ).fetchone()

    if not row:
        return False

    secret = decrypt_secret(row[0])
    step = matching_step(secret, code)

    if step is None or step <= row[1]:
        return False

    result = conn.execute(
        """UPDATE user_mfa
           SET last_used_step = ?
           WHERE user_id = ?
           AND enabled = 1
           AND last_used_step < ?""",
        (step, user_id, step)
    )

    return result.rowcount == 1


def confirm_mfa(conn, user_id, code):
    row = conn.execute(
        """SELECT secret_encrypted FROM user_mfa
           WHERE user_id = ? AND enabled = 0""",
        (user_id,)
    ).fetchone()

    if not row:
        return False

    secret = decrypt_secret(row[0])
    step = matching_step(secret, code)

    if step is None:
        return False

    result = conn.execute(
        """UPDATE user_mfa
           SET enabled = 1,
               last_used_step = ?,
               enabled_at = CURRENT_TIMESTAMP
           WHERE user_id = ?
           AND enabled = 0
           AND secret_encrypted = ?""",
        (step, user_id, row[0])
    )

    if result.rowcount != 1:
        return False

    conn.execute(
        """UPDATE users
           SET auth_version = auth_version + 1
           WHERE id = ?""",
        (user_id,)
    )

    return True
