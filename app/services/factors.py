"""Optional WebAuthn and delivery methods bound to a password challenge."""
import hmac
import json
import re
import secrets
from urllib.parse import urlsplit

import webauthn
from flask import current_app, request, session
from sqlalchemy import update
from sqlalchemy.dialects.sqlite import insert
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                    UserVerificationRequirement)

from ..extensions import db
from ..models import User, MfaOptions
from .audit import audit
from .delivery import deliver

NAMES = {"totp": "Authenticator app", "passkey": "Passkey / Windows Hello",
         "email": "Email code", "sms": "SMS code"}
REQUIRED = UserVerificationRequirement.REQUIRED


def origin():
    configured = current_app.config["PASSKEY_ORIGIN"]
    actual = request.host_url.rstrip("/")
    if configured:
        if actual == configured and (configured.startswith("https://") or
                                     re.fullmatch(r"http://localhost(:\d+)?", configured)):
            return configured
    elif re.fullmatch(r"http://localhost(:\d+)?", actual):
        return actual
    return None


def configured(method):
    cfg = current_app.config
    if method == "passkey":
        return bool(origin())
    if method == "totp":
        return True
    fields = ("SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM") if method == "email" else (
        "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM")
    return all(cfg[field] for field in fields)


def available_methods(user, setup):
    row = db.session.get(MfaOptions, user.id)
    registered = {"totp": user.has_totp,
                  "email": bool(row and row.email_enabled), "sms": bool(row and row.phone),
                  "passkey": bool(row and row.credential_id)}
    return {name: title for name, title in NAMES.items()
            if registered[name] != setup and configured(name)}


def code_digest(challenge, code):
    return hmac.digest(current_app.secret_key.encode(),
                       f"delivery:{challenge}:{code}".encode(), "sha256")


def begin(user, method, setup, now):
    challenge = secrets.token_hex(32)
    db.session.execute(insert(MfaOptions).values(user_id=user.id).on_conflict_do_nothing())
    row = db.session.get(MfaOptions, user.id)
    row.challenge = challenge
    row.code_digest = None
    info = {"method": method, "challenge": challenge}
    if method in ("email", "sms"):
        if now < row.next_send:
            db.session.rollback()
            return "Wait a minute before requesting another code."
        destination = user.email
        if method == "sms":
            destination = request.form.get("phone", "").strip() if setup else row.phone
            if not re.fullmatch(r"\+[1-9][0-9]{7,14}", destination or ""):
                db.session.rollback()
                return "Enter an international number including + and the country code."
            if setup:
                info["phone"] = destination
        code = f"{secrets.randbelow(1000000):06d}"
        row.next_send = now + 60
        row.code_digest = code_digest(challenge, code)
    db.session.commit()
    session.pop("alternative", None)
    if method != "passkey":
        try:
            deliver(method, destination, code)
        except (OSError, ValueError):
            audit("delivery_failed", user.id)
            db.session.commit()
            return "Delivery failed. Check the provider setup or use another method."
    session["alternative"] = info
    return None


def passkey_options(user, setup, challenge):
    rp_id = urlsplit(origin()).hostname
    if setup:
        options = webauthn.generate_registration_options(
            rp_id=rp_id, rp_name="Secure Cloud Storage", user_name=user.username,
            user_id=str(user.id).encode(), challenge=bytes.fromhex(challenge),
            authenticator_selection=AuthenticatorSelectionCriteria(user_verification=REQUIRED))
    else:
        row = db.session.get(MfaOptions, user.id)
        options = webauthn.generate_authentication_options(
            rp_id=rp_id, challenge=bytes.fromhex(challenge), user_verification=REQUIRED,
            allow_credentials=[PublicKeyCredentialDescriptor(id=row.credential_id)])
    return json.loads(webauthn.options_to_json(options))


def verify_passkey(row, challenge, setup):
    args = dict(credential=request.form.get("credential", ""),
                expected_challenge=bytes.fromhex(challenge), expected_origin=origin(),
                expected_rp_id=urlsplit(origin()).hostname, require_user_verification=True)
    if setup:
        result = webauthn.verify_registration_response(**args)
        row.credential_id = result.credential_id
        row.public_key = result.credential_public_key
        row.sign_count = result.sign_count
    else:
        result = webauthn.verify_authentication_response(
            **args, credential_public_key=row.public_key, credential_current_sign_count=row.sign_count)
        if result.credential_id != row.credential_id:
            return False
        row.sign_count = result.new_sign_count
    return True


def check_alternative(user, info, setup, now):
    method, challenge = info["method"], info["challenge"]
    row = db.session.get(MfaOptions, user.id)
    if not row or row.challenge != challenge:
        return False
    if method == "passkey":
        try:
            if not verify_passkey(row, challenge, setup):
                return False
        except (WebAuthnException, ValueError, TypeError, KeyError, IndexError, OverflowError):
            return False
    else:
        value = request.form.get("delivery_code", "")
        if not row.code_digest or not hmac.compare_digest(row.code_digest, code_digest(challenge, value)):
            return False
        if setup and method == "email":
            row.email_enabled = True
        if setup and method == "sms":
            row.phone = info["phone"]

    # The conditional claim prevents reuse even if two browsers submit at once.
    with db.session.no_autoflush:
        claim = db.session.execute(update(MfaOptions).where(
            MfaOptions.user_id == user.id, MfaOptions.challenge == challenge
        ).values(challenge=None, code_digest=None))
        changes = dict(failed_attempts=0, locked_until=0)
        if user.last_totp_step is None:
            # -1 means enrolled with another method, no accepted TOTP step yet.
            changes.update(last_totp_step=-1, totp_encrypted=None)
        active = db.session.execute(update(User).where(
            User.id == user.id, User.enabled.is_(True), User.locked_until <= now,
            User.session_version == user.session_version,
            User.totp_encrypted == user.totp_encrypted
        ).values(**changes))
    if claim.rowcount != 1 or active.rowcount != 1:
        db.session.rollback()
        return False
    return True
