import base64
import io
import secrets

import pyotp
import qrcode
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app
from sqlalchemy import or_, update

from ..extensions import db
from ..models import User
from .authentication import record_failure

INTERVAL = 30


def configure_cipher(app):
    value = app.config.get("TOTP_ENCRYPTION_KEY") or ""
    try:
        key = bytes.fromhex(value)
    except ValueError:
        key = b""
    other_keys = (app.secret_key.lower(), (app.config.get("FILE_MASTER_KEY") or "").lower())
    if len(value) != 64 or len(key) != 32 or value.lower() in other_keys:
        raise RuntimeError("Set an independent 64-digit hex TOTP_ENCRYPTION_KEY. See README.")
    app.extensions["totp_cipher"] = AESGCM(key)


def associated_data(user):
    return f"totp:{user.id}".encode()


def begin_setup(user, now):
    # A new password challenge replaces any unfinished setup, never a confirmed one.
    nonce = secrets.token_bytes(12)
    cipher = current_app.extensions["totp_cipher"]
    encrypted = nonce + cipher.encrypt(nonce, pyotp.random_base32().encode(), associated_data(user))
    result = db.session.execute(
        update(User)
        .where(User.id == user.id, User.last_totp_step == user.last_totp_step,
               or_(User.last_totp_step.is_(None), User.last_totp_step == -1), User.locked_until <= now,
               User.enabled.is_(True), User.session_version == user.session_version)
        .values(totp_encrypted=encrypted)
    )
    db.session.commit()
    return nonce.hex() if result.rowcount == 1 else None


def authenticator(user):
    blob = user.totp_encrypted
    cipher = current_app.extensions["totp_cipher"]
    secret = cipher.decrypt(blob[:12], blob[12:], associated_data(user))
    return pyotp.TOTP(secret.decode(), interval=INTERVAL)


def qr_image(totp, username):
    uri = totp.provisioning_uri(name=username, issuer_name="Secure Cloud Storage")
    buffer = io.BytesIO()
    qrcode.make(uri).save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def verify_code(user, totp, code, now):
    step = now // INTERVAL
    if len(code) == 6 and code.isascii() and code.isdigit() and totp.verify(code, for_time=now):
        # Claim this step atomically. Two concurrent requests cannot both succeed.
        result = db.session.execute(
            update(User)
            .where(User.id == user.id, User.locked_until <= now,
                   User.enabled.is_(True), User.session_version == user.session_version,
                   User.totp_encrypted == user.totp_encrypted,
                   or_(User.last_totp_step.is_(None), User.last_totp_step < step))
            .values(last_totp_step=step, failed_attempts=0, locked_until=0)
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 1:
            # The caller commits the OTP claim with the operation it authorizes.
            return True
    record_failure(user.id, now, "otp_failure")
    return False
