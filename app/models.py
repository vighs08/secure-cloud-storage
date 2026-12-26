from .extensions import db


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(32), unique=True, nullable=False)
    email = db.Column(db.String(254), unique=True, nullable=False)
    password_hash = db.Column(db.Text, nullable=False)
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.Integer, nullable=False, default=0)  # Unix seconds
    totp_encrypted = db.Column(db.LargeBinary)  # Nonce followed by ciphertext and tag
    last_totp_step = db.Column(db.Integer)  # NULL before MFA, -1 for non-TOTP enrollment
    role = db.Column(db.String(10), nullable=False, default="user", server_default="user")
    enabled = db.Column(db.Boolean, nullable=False, default=True, server_default="1")
    session_version = db.Column(db.Integer, nullable=False, default=0, server_default="0")

    @property
    def has_totp(self):
        return self.last_totp_step is not None and self.last_totp_step >= 0


class MfaOptions(db.Model):
    __tablename__ = "mfa_options"

    user_id = db.Column(db.ForeignKey("users.id"), primary_key=True)
    email_enabled = db.Column(db.Boolean, nullable=False, default=False)
    phone = db.Column(db.String(16))
    credential_id = db.Column(db.LargeBinary, unique=True)
    public_key = db.Column(db.LargeBinary)
    sign_count = db.Column(db.Integer, default=0)
    # Only the most recently issued alternative challenge can be used.
    challenge = db.Column(db.String(64))
    code_digest = db.Column(db.LargeBinary)
    next_send = db.Column(db.Integer, default=0, nullable=False)


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    occurred_at = db.Column(db.DateTime, nullable=False, server_default=db.func.current_timestamp())
    event = db.Column(db.String(40), nullable=False)
    actor_id = db.Column(db.ForeignKey("users.id"))
    target_id = db.Column(db.ForeignKey("users.id"))
    file_id = db.Column(db.String(36))  # Remains in history after deletion


class StoredFile(db.Model):
    __tablename__ = "files"

    id = db.Column(db.String(36), primary_key=True)
    owner_id = db.Column(db.ForeignKey("users.id"), nullable=False, index=True)
    filename = db.Column(db.String(200), nullable=False)
    size = db.Column(db.Integer, nullable=False)
    backend = db.Column(db.String(8), nullable=False, default="local", server_default="local")
    file_nonce = db.Column(db.LargeBinary, nullable=False)
    key_nonce = db.Column(db.LargeBinary, nullable=False, unique=True)
    wrapped_key = db.Column(db.LargeBinary, nullable=False)


class RecoveryCode(db.Model):
    __tablename__ = "recovery_codes"

    user_id = db.Column(db.ForeignKey("users.id"), primary_key=True)
    digest = db.Column(db.LargeBinary(32), primary_key=True)


class FileShare(db.Model):
    __tablename__ = "file_shares"

    file_id = db.Column(db.ForeignKey("files.id", ondelete="CASCADE"), primary_key=True)
    recipient_id = db.Column(db.ForeignKey("users.id"), primary_key=True, index=True)
    expires_at = db.Column(db.Integer, nullable=False)  # Unix seconds
