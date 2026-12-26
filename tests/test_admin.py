import io
import re
import secrets

import pytest

from app.extensions import db
from app.models import AuditLog, User
from app.services.totp import authenticator


def submit(client, path, page=None, **fields):
    html = client.get(page or path).data
    fields["csrf_token"] = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', html)[1].decode()
    return client.post(path, data=fields)


def sign_in(app, client, credentials):
    assert submit(client, "/login", **credentials).location == "/mfa"
    assert client.get("/admin/").location == "/login"
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == credentials["username"]))
        code = authenticator(user).now()
    response = submit(client, "/mfa", code=code)
    assert response.location == "/dashboard" or b"Save your recovery codes" in response.data
    assert client.get("/dashboard").status_code == 200


@pytest.fixture
def admin(app, account, clock):
    browser = app.test_client()
    credentials = dict(username="manager", password=secrets.token_hex(16) + "Aa1!")
    submit(browser, "/register", email="manager@example.org", **credentials)
    result = app.test_cli_runner().invoke(args=["promote-admin", "manager"])
    assert result.exit_code == 0, result.output
    sign_in(app, browser, credentials)
    assert browser.get("/admin/").status_code == 200
    return browser


def test_signup_cannot_promote(app, client, clock):
    credentials = dict(username="eve", password=secrets.token_hex(16) + "Aa1!")
    submit(client, "/register", email="eve@example.org", role="admin", **credentials)
    sign_in(app, client, credentials)
    assert client.get("/admin/logs").status_code == 403
    assert submit(client, "/admin/accounts/1/disable", "/dashboard").status_code == 403
    assert app.test_cli_runner().invoke(args=["promote-admin", "eve"]).exit_code == 0
    assert client.get("/admin/").location == "/login"


def test_admin_cannot_read_files_and_actions_logged(app, client, account, admin, folder):
    sign_in(app, client, account)
    submit(client, "/files/upload", "/dashboard", file=(io.BytesIO(b"secret"), "private.txt"))
    blob, = folder.iterdir()
    path = "/files/" + blob.stem
    assert b"private.txt" not in admin.get("/dashboard").data
    assert admin.get(path + "/download").status_code == 404
    assert submit(admin, path + "/delete", "/dashboard").status_code == 404
    assert client.get(path + "/download").data == b"secret"
    blob.write_bytes(b"damaged")
    assert client.get(path + "/download").status_code == 409
    assert submit(client, path + "/delete", "/dashboard").location == "/dashboard"
    logs = admin.get("/admin/logs").data
    for text in (b"Upload", b"Download", b"Delete", b"Integrity failure", b"Login", b"Cli promote"):
        assert text in logs
    for value in (account["password"], "private.txt", app.secret_key, app.config["FILE_MASTER_KEY"]):
        assert value.encode() not in logs


def test_disable_revokes_all_sessions_and_pending(app, client, account, admin, clock):
    sign_in(app, client, account)
    clock(30)
    second = app.test_client()
    sign_in(app, second, account)
    pending = app.test_client()
    submit(pending, "/login", **account)
    assert admin.post("/admin/accounts/1/disable").status_code == 400
    assert submit(admin, "/admin/accounts/1/disable", "/admin/").status_code == 302
    assert client.get("/dashboard").location == "/login"
    assert b"Sign-in failed" in submit(client, "/login", **account).data
    submit(admin, "/admin/accounts/1/enable", "/admin/")
    assert second.get("/dashboard").location == "/login"
    assert pending.get("/mfa").location == "/login"
    clock(30)
    sign_in(app, client, account)
    assert submit(admin, "/admin/accounts/2/disable", "/admin/").status_code == 403


def test_unlock_and_failure_audit(app, client, account, admin):
    for _ in range(4):
        submit(client, "/login", username="alice", password="wrong")
    submit(client, "/login", **account)
    submit(client, "/mfa", code="bad")
    assert b"Sign-in failed" in submit(client, "/login", **account).data
    submit(admin, "/admin/accounts/1/unlock", "/admin/")
    sign_in(app, client, account)
    with app.app_context():
        events = list(db.session.scalars(db.select(AuditLog.event)))
        assert events.count("password_failure") == 4
        assert {"otp_failure", "lockout", "admin_unlock", "login_denied"} <= set(events)
