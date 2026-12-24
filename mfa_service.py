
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
