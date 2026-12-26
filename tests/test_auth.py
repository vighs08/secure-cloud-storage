import time

import pytest

from app import create_app
from app.config import settings
from app.extensions import db
from app.models import User
from app.services.authentication import hasher


def test_registration_hash(app, account):
    with app.app_context():
        user = db.session.scalar(db.select(User))
        assert user.password_hash.startswith("$argon2id$")
        assert hasher.verify(user.password_hash, account["password"])


@pytest.mark.parametrize("change", [
    {"password": "Short1!"}, {"password": "alllowercasepassword"},
    {"email": "invalid"}, {"username": "a/b"},
])
def test_invalid_registration(app, post, change):
    data = dict(username="alice", email="alice@example.org", password="SampleTextOnly!123")
    post("/register", **(data | change))
    with app.app_context():
        assert db.session.scalar(db.select(User)) is None


def test_duplicates(post, account):
    for name, email in [("ALICE", "new@example.org"), ("bob", "ALICE@example.org")]:
        response = post("/register", username=name, email=email, password=account["password"])
        assert b"already registered" in response.data


def test_login_and_logout(client, post, account, otp, clock):
    assert client.get("/dashboard").location == "/login"
    assert post("/login", **account).location == "/mfa"
    response = post("/mfa", code=otp())
    assert b"Save your recovery codes" in response.data
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Secure" not in cookie
    assert b"Welcome, alice" in client.get("/dashboard").data
    assert client.get("/logout").status_code == 405
    assert post("/logout").location == "/login"
    assert client.get("/dashboard").location == "/login"


def test_failures(client, post, account):
    for name in ("alice", "unknown"):
        assert b"Sign-in failed" in post("/login", username=name, password="wrong").data
        assert client.get("/dashboard").location == "/login"


@pytest.mark.parametrize("path", ["/login", "/register", "/logout", "/mfa"])
def test_csrf_required(client, path):
    assert client.post(path).status_code == 400


def test_cookie_default(monkeypatch):
    monkeypatch.delenv("SESSION_COOKIE_SECURE", raising=False)
    assert settings()["SESSION_COOKIE_SECURE"] is True
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "false")
    assert settings()["SESSION_COOKIE_SECURE"] is False


def test_missing_secret():
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app({"SECRET_KEY": ""})


def test_idle_timeout(client, post, account, monkeypatch, otp, clock):
    post("/login", **account)
    post("/mfa", code=otp())
    start = time.time()
    for seconds in (800, 1600):
        monkeypatch.setattr(time, "time", lambda: start + seconds)
        assert client.get("/dashboard").status_code == 200
    monkeypatch.setattr(time, "time", lambda: start + 2501)
    assert client.get("/dashboard").location == "/login"
