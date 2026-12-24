import time

from cryptography.exceptions import InvalidTag
from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from ..extensions import db
from ..models import User
from ..services.audit import audit
from ..services.recovery import consume_code, issue_codes
from ..services.totp import authenticator, begin_setup, qr_image, verify_code

mfa = Blueprint("mfa", __name__)


def restart():
    session.clear()
    flash("Please sign in again.")
    return redirect(url_for("auth.login"))


def start_challenge(user):
    session.clear()
    session["version"] = user.session_version
    now = int(time.time())
    if user.last_totp_step is None:
        nonce = begin_setup(user, now)
        if nonce is None:
            return restart()
        session["setup_nonce"] = nonce
    session["pending_id"] = user.id
    session["expires"] = now + 300
    return redirect(url_for("mfa.challenge"))


@mfa.route("/mfa", methods=["GET", "POST"])
def challenge():
    now = int(time.time())
    if "pending_id" not in session or now >= session.get("expires", 0):
        return restart()
    user = db.session.get(User, session["pending_id"])
    if (not user or not user.enabled or session.get("version") != user.session_version
            or user.locked_until > now or not user.totp_encrypted):
        return restart()
    enrolling = user.last_totp_step is None
    if enrolling != ("setup_nonce" in session):
        return restart()
    if enrolling and session["setup_nonce"] != user.totp_encrypted[:12].hex():
        return restart()
    try:
        totp = authenticator(user)
    except (InvalidTag, ValueError):
        audit("mfa_integrity_failure", user.id)
        db.session.commit()
        session.clear()
        return "Authenticator unavailable. Contact the administrator.", 503

    if request.method == "POST":
        version = user.session_version
        codes = None
        if not enrolling and "recovery_code" in request.form:
            accepted = consume_code(user, request.form["recovery_code"], now)
        else:
            accepted = verify_code(user, totp, request.form.get("code", ""), now)
            if accepted:
                audit("login", user.id)
                if enrolling:
                    codes = issue_codes(user.id)
                db.session.commit()
        if accepted:
            session.clear()
            session["version"] = version
            session.permanent = True
            session["verified_user_id"] = user.id
            if codes:
                return render_template("recovery.html", codes=codes)
            return redirect(url_for("auth.dashboard"))
        if user.locked_until > now:
            return restart()
        flash("Invalid or already used code. Try a fresh code.")
        return redirect(url_for("mfa.challenge"))

    image = qr_image(totp, user.username) if enrolling else None
    return render_template("mfa.html", image=image)
