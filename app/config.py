import os
from datetime import timedelta


def minutes(name):
    value = int(os.getenv(name, "15"))
    if value < 1:
        raise ValueError(f"{name} must be positive")
    return timedelta(minutes=value)


def settings():
    secure = os.getenv("SESSION_COOKIE_SECURE", "true").lower()
    if secure not in ("true", "false"):
        raise ValueError("SESSION_COOKIE_SECURE must be true or false")
    return {
        **{name: os.getenv(name, "") for name in (
            "SMTP_HOST", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_FROM",
            "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM")},
        "SMTP_PORT": int(os.getenv("SMTP_PORT", "587")),
        "PASSKEY_ORIGIN": os.getenv("PASSKEY_ORIGIN", "").rstrip("/"),
        "SECRET_KEY": os.getenv("SECRET_KEY"),
        "TOTP_ENCRYPTION_KEY": os.getenv("TOTP_ENCRYPTION_KEY"),
        "FILE_MASTER_KEY": os.getenv("FILE_MASTER_KEY"),
        "STORAGE_BACKEND": os.getenv("STORAGE_BACKEND", "local").strip().lower(),
        "S3_BUCKET": os.getenv("S3_BUCKET", "").strip(),
        "S3_REGION": os.getenv("S3_REGION", "").strip(),
        "SQLALCHEMY_DATABASE_URI": "sqlite:///database.db",
        "SQLALCHEMY_ENGINE_OPTIONS": {"hide_parameters": True},
        "SESSION_COOKIE_SECURE": secure == "true",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "PERMANENT_SESSION_LIFETIME": minutes("SESSION_MINUTES"),
        "SESSION_REFRESH_EACH_REQUEST": True,
        "LOCKOUT_DURATION": minutes("LOCKOUT_MINUTES"),
        "MAX_CONTENT_LENGTH": 16 * 1024,
        "MAX_FORM_PARTS": 8,
    }
