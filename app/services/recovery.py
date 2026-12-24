"""Random, high-entropy backup factors. Plaintext exists only during issuance."""
import hashlib
import secrets

from sqlalchemy import delete, update

from ..extensions import db
from ..models import RecoveryCode, User
from .audit import audit
from .authentication import record_failure


def digest(code):
    normalized = code.strip().replace("-", "").upper()
    return hashlib.sha256(normalized.encode()).digest()


def issue_codes(user_id):
    # The caller commits together with enrollment or replacement.
    db.session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user_id))
    codes = []
    for _ in range(10):
        raw = secrets.token_hex(16).upper()
        code = "-".join(raw[i:i + 8] for i in range(0, 32, 8))
        db.session.add(RecoveryCode(user_id=user_id, digest=digest(code)))
        codes.append(code)
    audit("recovery_issued", user_id)
    return codes


def consume_code(user, code, now):
    # One conditional DELETE claims the code even for concurrent submissions.
    user_id = user.id
    claimed = db.session.execute(delete(RecoveryCode).where(
        RecoveryCode.user_id == user_id, RecoveryCode.digest == digest(code)))
    if claimed.rowcount == 1:
        result = db.session.execute(
            update(User).where(User.id == user_id, User.enabled.is_(True),
                               User.session_version == user.session_version,
                               User.last_totp_step.is_not(None), User.locked_until <= now)
            .values(failed_attempts=0, locked_until=0))
        if result.rowcount == 1:
            audit("recovery_used", user_id)
            audit("login", user_id)
            db.session.commit()
            return True
        db.session.rollback()
    record_failure(user_id, now, "recovery_failure")
    return False
