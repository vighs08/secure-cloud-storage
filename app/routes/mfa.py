import time

from cryptography.exceptions import InvalidTag
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from sqlalchemy.exc import IntegrityError

from ..extensions import db
from ..models import User
from ..services.audit import audit
from ..services.authentication import record_failure
from ..services.factors import available_methods, begin, check_alternative, passkey_options, origin, configured
from ..services.recovery import consume_code, issue_codes
from ..services.totp import authenticator, begin_setup, qr_image, verify_code

mfa = Blueprint("mfa", __name__)


def restart():
    session.clear()
    flash("Please sign in again.", "error")
    return redirect(url_for("auth.login"))


def start_challenge(user, adding=None):
    session.clear()
    session["version"] = user.session_version
    now = int(time.time())
    if adding:
        session["adding"] = adding
    if user.last_totp_step is None or adding == "totp":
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
            or user.locked_until > now):
        return restart()
    first = user.last_totp_step is None
    adding = session.get("adding")
    setup = first or bool(adding)
    methods = available_methods(user, setup)
    if adding:
        if adding not in methods:
            return restart()
        methods = {adding: methods[adding]}
    enrolling = setup and "totp" in methods
    if enrolling != ("setup_nonce" in session):
        return restart()
    if enrolling and (not user.totp_encrypted or session["setup_nonce"] != user.totp_encrypted[:12].hex()):
        return restart()

    if "totp" in methods:
        try:
            totp = authenticator(user)
        except (InvalidTag, ValueError):
            audit("mfa_integrity_failure", user.id)
            db.session.commit()
            session.clear()
            return render_template("file_error.html", status=503, message="Authenticator unavailable. Contact the administrator."), 503

    info = session.get("alternative")
    if info and info["method"] not in methods:
        return restart()

    if request.method == "POST":
        if "start_method" in request.form:
            method = request.form["start_method"]
            if method not in methods or method == "totp":
                return restart()
            error = begin(user, method, setup, now)
            if error:
                flash(error, "error")
            return redirect(url_for("mfa.challenge"))
        if "choose_again" in request.form:
            session.pop("alternative", None)
            return redirect(url_for("mfa.challenge"))

        version = user.session_version
        codes = None
        if info:
            method = info["method"]
            accepted = check_alternative(user, info, setup, now)
            if not accepted:
                record_failure(user.id, now, method + "_failure")
        elif not setup and "recovery_code" in request.form:
            method = "recovery"
            accepted = consume_code(user, request.form["recovery_code"], now)
        elif "totp" in methods:
            method = "totp"
            accepted = verify_code(user, totp, request.form.get("code", ""), now)
        else:
            return restart()
        if accepted:
            if method != "recovery":
                if setup:
                    version += 1
                    user.session_version = version
                    audit(method + "_enrolled", user.id)
                if not adding:
                    audit("login", user.id)
                try:
                    if first:
                        codes = issue_codes(user.id)
                    db.session.commit()
                except IntegrityError:
                    db.session.rollback()
                    return restart()
            session.clear()
            session["version"] = version
            session.permanent = True
            session["verified_user_id"] = user.id
            session["verified_at"] = now
            if adding:
                flash("Verification method added.", "success")
            if codes:
                return render_template("recovery.html", codes=codes)
            return redirect(url_for("auth.dashboard"))
        if user.locked_until > now:
            return restart()
        if method == "passkey":
            flash("Passkey verification failed. Start a new passkey request.", "error")
            session.pop("alternative", None)
        else:
            flash("Invalid or already used code. Try a fresh code.", "error")
        return redirect(url_for("mfa.challenge"))

    # A new sign-in before enrollment replaces the pending QR. Distinguish
    # entries on the phone using a short label from the public setup nonce.
    label = f"{user.username} - {session['setup_nonce'][:6].upper()}" if enrolling else None
    manual = enrolling and request.args.get("setup") == "manual" and not info
    image = qr_image(totp, label) if enrolling and not manual and not info else None
    options = None
    if info and info["method"] == "passkey":
        options = passkey_options(user, setup, info["challenge"])
    unavailable = [name for name in ("email", "sms") if first and not configured(name)]
    return render_template("mfa.html", image=image, label=label, methods=methods, unavailable=unavailable,
                           manual_key=totp.secret if manual else None, setup=setup,
                           info=info, options=options, local_hint=not origin() and request.host.split(':')[0] == '127.0.0.1')
