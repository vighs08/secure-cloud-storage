import secrets
import time

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError
from flask import current_app
from sqlalchemy import case, update

from ..extensions import db
from ..models import User
from .audit import audit

hasher = PasswordHasher(type=Type.ID)
# Perform a real verification even for unknown usernames.
_dummy_hash = hasher.hash(secrets.token_urlsafe(32))
FAILURE_LIMIT = 5


def authenticate(username, password):
    user = db.session.scalar(db.select(User).where(User.username == username))
    try:
        hasher.verify(user.password_hash if user else _dummy_hash, password)
        valid = True
    except VerifyMismatchError:
        valid = False

    now = int(time.time())
    if not user or not user.enabled or user.locked_until > now:
        audit("login_denied", user.id if user else None)
        db.session.commit()
        return None
    if not valid:
        record_failure(user.id, now)
        return None
    return user


def record_failure(user_id, now, event="password_failure"):
    # The first failure after a completed lockout starts a new batch.
    count = case((User.locked_until > 0, 1), else_=User.failed_attempts + 1)
    deadline = now + int(current_app.config["LOCKOUT_DURATION"].total_seconds())
    statement = (
        update(User)
        .where(User.id == user_id, User.locked_until <= now, User.enabled.is_(True))
        .values(failed_attempts=count,
                locked_until=case((count >= FAILURE_LIMIT, deadline), else_=0))
    )
    result = db.session.execute(statement.execution_options(synchronize_session=False))
    audit(event, user_id)
    if result.rowcount and db.session.scalar(db.select(User.locked_until).where(User.id == user_id)) > now:
        audit("lockout", user_id)
    db.session.commit()
