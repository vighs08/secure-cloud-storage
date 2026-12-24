import time

from cryptography.exceptions import InvalidTag
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from sqlalchemy.exc import IntegrityError

from ..extensions import db
from ..forms import LoginForm, RegisterForm
from ..models import User, StoredFile
from ..services.authentication import authenticate, hasher
from ..services.audit import audit
from ..services.totp import authenticator, verify_code
from ..services.recovery import issue_codes
from ..services.sharing import shared_files
from .mfa import start_challenge

auth = Blueprint("auth", __name__)


@auth.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        user = User(username=form.username.data, email=form.email.data,
                    password_hash=hasher.hash(form.password.data))
        db.session.add(user)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Username or email already registered.")
        else:
            flash("Account created. Sign in to continue.")
            return redirect(url_for("auth.login"))
    return render_template("account.html", form=form, registering=True)


@auth.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = authenticate(form.username.data, form.password.data)
        if user:
            return start_challenge(user)
        flash("Sign-in failed. Check your details or try again later.")
    return render_template("account.html", form=form, registering=False)


def verified_user():
    # Stage 1 cookies only contained user_id and cannot pass this check.
    user_id = session.get("verified_user_id")
    user = db.session.get(User, user_id) if user_id else None
    if (user and user.enabled and user.last_totp_step is not None
            and session.get("version") == user.session_version):
        return user
    if user_id:
        session.clear()
    return None


@auth.get("/")
def dashboard():
    user = verified_user()
    if not user:
        return redirect(url_for("auth.login"))
    query = db.select(StoredFile).where(StoredFile.owner_id == user.id).order_by(StoredFile.filename)
    return render_template("dashboard.html", user=user, files=db.session.scalars(query).all(),
                           received=shared_files(user.id))


@auth.post("/recovery-codes")
def replace_codes():
    user = verified_user()
    if not user:
        return redirect(url_for("auth.login"))
    # Bind both checks to the current account. Never accept a submitted username.
    if authenticate(user.username, request.form.get("password", "")) is None:
        flash("Could not verify your password and authenticator code. Try again later.")
        return redirect(url_for("auth.dashboard"))
    try:
        totp = authenticator(user)
    except (InvalidTag, ValueError):
        audit("mfa_integrity_failure", user.id)
        db.session.commit()
        return "Authenticator unavailable. Contact the administrator.", 503
    if not verify_code(user, totp, request.form.get("code", ""), int(time.time())):
        flash("Verification failed. Wait for a new authenticator code and try again.")
        return redirect(url_for("auth.dashboard"))
    # Consume the OTP and replace the hashes together, or neither.
    codes = issue_codes(user.id)
    db.session.commit()
    # A browser refresh must not resubmit the same form and rotate codes.
    session.pop("csrf_token", None)
    return render_template("recovery.html", codes=codes)


@auth.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
