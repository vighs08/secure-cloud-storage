import re
import secrets
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from app import create_app
from app.extensions import db
from app.models import User
from app.services.authentication import hasher
from app.services.totp import authenticator


def test_password_cannot_skip_otp(client, post, account):
    assert client.get("/mfa").location == "/login"
    assert post("/login", **account).location == "/mfa"
    assert client.get("/dashboard").location == "/login"
    with client.session_transaction() as state:
        assert "pending_id" in state and "verified_user_id" not in state
        state.clear()
        state["user_id"] = 1  # Old Stage 1 cookie
    assert client.get("/dashboard").location == "/login"


def test_enrollment_and_replay(app, client, post, account, otp, clock):
    post("/login", **account)
    page = client.get("/mfa")
    assert b"data:image/png;base64,iVBOR" in page.data
    assert page.headers["Cache-Control"] == "no-store"
    with app.app_context():
        user = db.session.scalar(db.select(User))
        secret = authenticator(user).secret.encode()
        assert secret not in user.totp_encrypted and secret not in page.data
        assert user.last_totp_step is None
    code = otp()
    assert b"Save your recovery codes" in post("/mfa", code=code).data
    post("/logout")
    post("/login", **account)
    assert b"data:image" not in client.get("/mfa").data
    assert client.get("/dashboard").location == "/login"
    assert post("/mfa", code=code).location == "/mfa"
    assert client.get("/dashboard").location == "/login"
    clock(30)
    assert post("/mfa", code=otp()).location == "/dashboard"


def test_setup_guides_retry_without_replacing_qr(client, post, account, clock, otp):
    post("/login", **account)
    page = client.get("/mfa").data
    assert b"Scanning alone" in page
    qr = re.search(rb'data:image/png;base64,([^"]+)', page)[1]
    wrong = f"{(int(otp()) + 1) % 1000000:06d}"
    assert post("/mfa", code=wrong).location == "/mfa"
    retry = client.get("/mfa").data
    assert qr in retry and b"newest Secure Cloud Storage entry" in retry
    clock(30)
    assert b"Save your recovery codes" in post("/mfa", code=otp()).data


def test_pending_setup_label_changes_only_on_new_login(client, post, account):
    def current_label():
        with client.session_transaction() as state:
            label = "alice - " + state["setup_nonce"][:6].upper()
        assert label.encode() in client.get("/mfa").data
        return label

    post("/login", **account)
    first = current_label()
    assert current_label() == first
    post("/login", **account)
    assert current_label() != first


def test_expired_code(post, account, clock, otp, client):
    post("/login", **account)
    previous = otp()
    clock(30)
    while otp() == previous:
        clock(30)
    assert post("/mfa", code=previous).location == "/mfa"
    assert client.get("/dashboard").location == "/login"


def test_pending_challenge_blocked_by_password_lockout(app, post, account, otp, clock, client):
    post("/login", **account)
    code = otp()
    page = client.get("/mfa")
    token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)[1].decode()
    other = app.test_client()
    login = other.get("/login")
    other_token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', login.data)[1].decode()
    for _ in range(5):
        other.post("/login", data=dict(username="alice", password="wrong", csrf_token=other_token))
    response = client.post("/mfa", data=dict(code=code, csrf_token=token))
    assert response.location == "/login"
    assert client.get("/dashboard").location == "/login"


def test_pending_timeout(post, account, clock, client):
    post("/login", **account)
    clock(299)
    assert client.get("/mfa").status_code == 200
    clock(1)
    assert client.get("/mfa").location == "/login"


def test_corrupted_secret_fails_closed(app, post, account, client):
    post("/login", **account)
    with app.app_context():
        user = db.session.scalar(db.select(User))
        blob = user.totp_encrypted
        user.totp_encrypted = blob[:-1] + bytes([blob[-1] ^ 1])
        db.session.commit()
    assert client.get("/mfa").status_code == 503
    assert client.get("/dashboard").location == "/login"


def test_key_required():
    with pytest.raises(RuntimeError, match="TOTP_ENCRYPTION_KEY"):
        create_app({"SECRET_KEY": secrets.token_hex(32), "TOTP_ENCRYPTION_KEY": ""})


def test_stage_one_upgrade():
    with TemporaryDirectory(dir=Path(__file__).parent) as folder:
        check_upgrade(Path(folder) / "old.db")


def check_upgrade(path):
    password = secrets.token_urlsafe(24)
    with sqlite3.connect(path) as conn:
        conn.execute("""CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE,
            email TEXT UNIQUE, password_hash TEXT, failed_attempts INTEGER, locked_until INTEGER)""")
        conn.execute("INSERT INTO users VALUES (7, 'alice', 'alice@example.org', ?, 3, 0)",
                     (hasher.hash(password),))
    conn.close()
    config = dict(TESTING=True, SECRET_KEY=secrets.token_hex(32), SESSION_COOKIE_SECURE=False,
                  FILE_MASTER_KEY=secrets.token_hex(32), STORAGE_DIR=path.parent, STORAGE_BACKEND="local",
                  TOTP_ENCRYPTION_KEY=secrets.token_hex(32),
                  SQLALCHEMY_DATABASE_URI=f"sqlite:///{path.as_posix()}")
    for _ in range(2):
        application = create_app(config)
        with application.app_context():
            user = db.session.get(User, 7)
            assert user.failed_attempts == 3 and user.last_totp_step is None
            assert user.role == "user" and user.enabled and user.session_version == 0
            db.session.remove()
            db.engine.dispose()
    client = application.test_client()
    page = client.get("/login")
    token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)[1].decode()
    response = client.post("/login", data=dict(username="alice", password=password, csrf_token=token))
    assert response.location == "/mfa"
    assert b"data:image/png" in client.get("/mfa").data
    assert client.get("/dashboard").location == "/login"
    with application.app_context():
        db.engine.dispose()
