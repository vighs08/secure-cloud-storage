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
from ..services.factors import available_methods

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
            flash("Username or email already registered.", "error")
        else:
            flash("Account created. Sign in to continue.", "success")
            return redirect(url_for("auth.login"))
    return render_template("account.html", form=form, registering=True)


@auth.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = authenticate(form.username.data, form.password.data)
        if user:
            return start_challenge(user)
        flash("Sign-in failed. Check your details or try again later.", "error")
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
def home():
    return render_template("home.html")


@auth.get("/dashboard")
def dashboard():
    user = verified_user()
    if not user:
        return redirect(url_for("auth.login"))
    query = db.select(StoredFile).where(StoredFile.owner_id == user.id).order_by(StoredFile.filename)
    return render_template("dashboard.html", user=user, files=db.session.scalars(query).all(),
                           received=shared_files(user.id), methods=available_methods(user, setup=True))


@auth.post("/mfa/add")
def add_factor():
    user = verified_user()
    if not user or time.time() - session.get("verified_at", 0) >= 300:
        flash("Sign in again before adding a verification method.", "error")
        return redirect(url_for("auth.login"))
    method = request.form.get("method")
    if method not in available_methods(user, setup=True):
        return redirect(url_for("auth.dashboard"))
    if not authenticate(user.username, request.form.get("password", "")):
        flash("Password verification failed or account locked.", "error")
        return redirect(url_for("auth.dashboard"))
    return start_challenge(user, adding=method)


@auth.post("/recovery-codes")
def replace_codes():
    user = verified_user()
    if not user:
        return redirect(url_for("auth.login"))
    if not user.has_totp:
        flash("Add an authenticator app before replacing recovery codes.", "error")
        return redirect(url_for("auth.dashboard"))
    # Bind both checks to the current account. Never accept a submitted username.
    if authenticate(user.username, request.form.get("password", "")) is None:
        flash("Could not verify your password and authenticator code. Try again later.", "error")
        return redirect(url_for("auth.dashboard"))
    try:
        totp = authenticator(user)
    except (InvalidTag, ValueError):
        audit("mfa_integrity_failure", user.id)
        db.session.commit()
        return render_template("file_error.html", status=503, message="Authenticator unavailable. Contact the administrator."), 503
    if not verify_code(user, totp, request.form.get("code", ""), int(time.time())):
        flash("Verification failed. Wait for a new authenticator code and try again.", "error")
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
