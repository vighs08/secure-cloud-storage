import time

import click
from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from flask.cli import with_appcontext

from ..extensions import db
from ..models import AuditLog, User
from ..services.audit import audit
from .auth import verified_user

admin = Blueprint("admin", __name__, url_prefix="/admin")


@click.command("promote-admin")
@click.argument("username")
@with_appcontext
def promote_admin(username):
    user = db.session.scalar(db.select(User).where(User.username == username.strip().lower()))
    if not user:
        raise click.ClickException("Account not found.")
    if user.role != "admin":
        user.role = "admin"
        user.session_version = User.session_version + 1
        audit("cli_promote", target_id=user.id)
        db.session.commit()
    click.echo("Administrator role active. Sign in again with MFA.")


@admin.before_request
def require_admin():
    g.admin = verified_user()
    if not g.admin:
        return redirect(url_for("auth.login"))
    if g.admin.role != "admin":
        audit("admin_denied", g.admin.id)
        db.session.commit()
        abort(403)


@admin.get("/")
def accounts():
    users = db.session.scalars(db.select(User).order_by(User.username)).all()
    return render_template("admin.html", users=users, now=int(time.time()))


@admin.post("/accounts/<int:user_id>/<action>")
def manage(user_id, action):
    if action not in {"enable", "disable", "unlock"}:
        abort(404)
    if user_id == g.admin.id:
        abort(403)
    target = db.get_or_404(User, user_id)
    if action == "unlock":
        target.failed_attempts = target.locked_until = 0
    else:
        target.enabled = action == "enable"
        if not target.enabled:
            target.session_version = User.session_version + 1
    audit("admin_" + action, g.admin.id, target_id=user_id)
    db.session.commit()
    flash("Account updated.", "success")
    return redirect(url_for("admin.accounts"))


@admin.get("/logs")
def logs():
    page = request.args.get("page", 1, type=int)
    events = db.paginate(db.select(AuditLog).order_by(AuditLog.id.desc()), page=page, per_page=30)
    return render_template("logs.html", events=events)
