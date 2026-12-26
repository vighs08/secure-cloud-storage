import re
import secrets
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import timedelta

import pytest

from app import create_app
from app.extensions import db
from app.models import User
from app.services.totp import authenticator


@pytest.fixture
def folder():
    with TemporaryDirectory(dir=Path(__file__).parent) as directory:
        yield Path(directory)


@pytest.fixture
def app(folder):
    application = create_app({
        "TESTING": True,
        "SECRET_KEY": secrets.token_hex(32),
        "TOTP_ENCRYPTION_KEY": secrets.token_hex(32),
        "FILE_MASTER_KEY": secrets.token_hex(32),
        "STORAGE_DIR": folder,
        "STORAGE_BACKEND": "local",
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "SESSION_COOKIE_SECURE": False,
        "PERMANENT_SESSION_LIFETIME": timedelta(minutes=15),
        "LOCKOUT_DURATION": timedelta(minutes=15),
    })
    yield application
    with application.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def post(client):
    # Exercise CSRF just like a browser, including after session rotation.
    def submit(path, **fields):
        page = client.get("/dashboard" if path == "/logout" else path)
        token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)
        return client.post(path, data=dict(fields, csrf_token=token[1].decode()))
    return submit


@pytest.fixture
def account(post):
    credentials = dict(username="alice", password=secrets.token_hex(12) + "Aa1!")
    assert post("/register", email="alice@example.org", **credentials).status_code == 302
    return credentials


@pytest.fixture
def otp(app):
    def generate(offset=0):
        import time
        with app.app_context():
            user = db.session.scalar(db.select(User))
            return authenticator(user).at(int(time.time()) + offset)
    return generate


@pytest.fixture
def clock(monkeypatch):
    import time
    now = [int(time.time()) // 30 * 30 + 5]
    monkeypatch.setattr(time, "time", lambda: now[0])

    def advance(seconds):
        now[0] += seconds
    return advance
