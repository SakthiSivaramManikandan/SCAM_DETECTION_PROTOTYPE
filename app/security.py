"""Masking of personal data (NFR10), password hashing, TOTP two-factor codes and signed tokens (NFR11).
Only the Python standard library is used."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import time

SECRET_KEY = os.environ.get("SCAMHELP_SECRET", "")
if not SECRET_KEY:
    key_file = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".secret_key")
    if not os.path.exists(key_file):
        with open(key_file, "w") as f:
            f.write(secrets.token_hex(32))
    SECRET_KEY = open(key_file).read().strip()

# ---------------------------------------------------------------- masking
MASKS = [
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "<EMAIL>"),
    (re.compile(r"\bLT\d{2}(?:\s?\d{4}){4}\b", re.I), "<IBAN>"),
    (re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}\b"), "<IBAN>"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "<CARD>"),
    (re.compile(r"(?<!\w)(?:\+?370|8)[ -]?\(?\d{1,3}\)?(?:[ -]?\d{2,3}){2,3}\b"), "<PHONE>"),
    (re.compile(r"(?<!\w)\+\d{1,3}(?:[ -]?\d{2,4}){2,4}\b"), "<PHONE>"),
    (re.compile(r"(?<![\w.,/-])\d{4,8}(?![\w.,/-])"), "<NUMBER>"),
]


def mask(text):
    for rx, repl in MASKS:
        text = rx.sub(repl, text)
    return text


# ---------------------------------------------------------------- passwords
def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()
    return f"{salt}${digest}"


def check_password(password, stored):
    salt, digest = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt).split("$", 1)[1], digest)


# ---------------------------------------------------------------- TOTP (RFC 6238)
def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret, t=None, step=30, digits=6):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((t or time.time()) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def check_totp(secret, code, window=1):
    now = time.time()
    return any(hmac.compare_digest(totp(secret, now + i * 30), str(code).strip()) for i in range(-window, window + 1))


def totp_uri(secret, username):
    return f"otpauth://totp/ScamHelp:{username}?secret={secret}&issuer=ScamHelp"


# ---------------------------------------------------------------- signed tokens
def make_token(user_id, role, hours=8):
    body = base64.urlsafe_b64encode(json.dumps({"uid": user_id, "role": role, "exp": int(time.time()) + hours * 3600}).encode()).decode()
    sig = hmac.new(SECRET_KEY.encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def read_token(token):
    try:
        body, sig = token.rsplit(".", 1)
        if not hmac.compare_digest(sig, hmac.new(SECRET_KEY.encode(), body.encode(), hashlib.sha256).hexdigest()):
            return None
        data = json.loads(base64.urlsafe_b64decode(body.encode()))
        return data if data["exp"] > time.time() else None
    except Exception:
        return None
