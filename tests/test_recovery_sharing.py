import io
import re
import secrets

import pytest

from app.extensions import db
from app.models import AuditLog, FileShare, RecoveryCode, User
from app.services.recovery import digest
from app.services.totp import authenticator


def send(browser, path, page="/dashboard", **fields):
    html = browser.get(page).data
    token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', html)
    return browser.post(path, data=dict(csrf_token=token[1].decode(), **fields))


def extract(response):
    assert response.status_code == 200 and response.headers["Cache-Control"] == "no-store"
    codes = re.findall(r"<code[^>]*>([A-F0-9-]+)</code>", response.get_data(as_text=True))
    assert len(codes) == len(set(codes)) == 10
    return codes


@pytest.fixture
def codes(post, account, clock, otp):
    post("/login", **account)
    return extract(post("/mfa", code=otp()))


def test_hashes_once_and_replay(app, client, codes, post, account):
    with app.app_context():
        hashes = set(db.session.scalars(db.select(RecoveryCode.digest)))
        assert hashes == {digest(code) for code in codes}
    with client.session_transaction() as state:
        assert all(code not in str(state) for code in codes)
    assert codes[0].encode() not in client.get("/dashboard").data
    assert client.get("/recovery-codes").status_code == 405
    post("/logout")
    assert send(client, "/mfa", "/login", recovery_code=codes[0]).location == "/login"
    assert send(client, "/recovery-codes", "/login").location == "/login"
    post("/login", **account)
    assert send(client, "/recovery-codes", "/mfa").location == "/login"
    assert post("/mfa", recovery_code=codes[0]).location == "/dashboard"
    post("/logout")
    post("/login", **account)
    assert post("/mfa", recovery_code=codes[0]).location == "/mfa"
    assert client.get("/dashboard").location == "/login"
    assert post("/mfa", recovery_code=codes[1]).location == "/dashboard"
    with app.app_context():
        assert len(db.session.scalars(db.select(RecoveryCode)).all()) == 8
        logs = [vars(row) for row in db.session.scalars(db.select(AuditLog))]
        assert {"recovery_used", "recovery_failure", "recovery_issued"} <= {r["event"] for r in logs}
        assert all(code not in str(logs) for code in codes)


def test_existing_user_and_replacement(app, client, codes, post, account, clock, otp):
    with app.app_context():
        db.session.execute(db.delete(RecoveryCode))  # Account enrolled before this upgrade
        db.session.commit()
    assert client.post("/recovery-codes").status_code == 400
    clock(30)
    first = extract(send(client, "/recovery-codes", password=account["password"], code=otp()))
    clock(30)
    second = extract(send(client, "/recovery-codes", password=account["password"], code=otp()))
    post("/logout")
    post("/login", **account)
    assert post("/mfa", recovery_code=first[0]).location == "/mfa"
    assert post("/mfa", recovery_code=second[0]).location == "/dashboard"


@pytest.mark.parametrize("failure", ["session_only", "password_only", "otp_only", "wrong_password",
                                     "wrong_otp", "expired", "recovery_instead"])
def test_rotation_requires_both_factors(app, client, codes, account, clock, otp, failure):
    clock(30)
    password, fresh = account["password"], otp()
    wrong = f"{(int(fresh) + 1) % 1000000:06d}"
    fields = {
        "session_only": {},
        "password_only": dict(password=password),
        "otp_only": dict(code=fresh),
        "wrong_password": dict(password="incorrect", code=fresh),
        "wrong_otp": dict(password=password, code=wrong),
        "expired": dict(password=password, code=fresh),
        "recovery_instead": dict(password=password, recovery_code=codes[0]),
    }
    if failure == "expired":
        clock(30)
        while otp() == fresh:
            clock(30)
    response = send(client, "/recovery-codes", **fields[failure])
    assert response.location == "/dashboard" and b"Save your recovery codes" not in response.data
    with app.app_context():
        assert db.session.get(User, 1).failed_attempts == 1
        assert set(db.session.scalars(db.select(RecoveryCode.digest))) == {digest(c) for c in codes}


def test_rotation_rejects_enrollment_and_rotation_replay(app, client, codes, account, clock, otp):
    def rotate():
        return send(client, "/recovery-codes", password=account["password"], code=otp())

    assert rotate().location == "/dashboard"  # Enrollment already consumed this step.
    clock(30)
    replacement = extract(rotate())
    with app.app_context():
        assert db.session.get(User, 1).failed_attempts == 0
    assert rotate().location == "/dashboard"
    with app.app_context():
        assert set(db.session.scalars(db.select(RecoveryCode.digest))) == {digest(c) for c in replacement}
        events = list(db.session.scalars(db.select(AuditLog.event)))
        assert events.count("login") == 1
        assert events.count("recovery_issued") == 2


def test_rotation_shares_login_lockout(app, client, codes, account, clock, otp):
    other = app.test_client()
    for _ in range(3):
        send(other, "/login", "/login", username="alice", password="incorrect")
    clock(30)
    send(client, "/recovery-codes", password="wrong", code=otp())
    send(client, "/recovery-codes", password=account["password"], code="bad")
    assert send(client, "/recovery-codes", password=account["password"], code=otp()).location == "/dashboard"
    assert b"Sign-in failed" in send(other, "/login", "/login", **account).data
    with app.app_context():
        assert db.session.get(User, 1).failed_attempts == 5
        assert set(db.session.scalars(db.select(RecoveryCode.digest))) == {digest(c) for c in codes}
        assert "lockout" in db.session.scalars(db.select(AuditLog.event)).all()
    clock(900)
    extract(send(client, "/recovery-codes", password=account["password"], code=otp()))


def test_recovery_shares_lockout(app, client, codes, post, account, clock):
    post("/logout")
    for _ in range(3):
        post("/login", username="alice", password="wrong")
    post("/login", **account)
    post("/mfa", code="bad")
    assert post("/mfa", recovery_code="invalid").location == "/login"
    assert b"Sign-in failed" in post("/login", **account).data
    clock(900)
    post("/login", **account)
    assert post("/mfa", recovery_code=codes[0]).location == "/dashboard"
    with app.app_context():
        assert db.session.get(User, 1).failed_attempts == 0


@pytest.fixture
def pair(app, client, folder, codes):
    other = app.test_client()
    credentials = dict(username="bob", password=secrets.token_hex(16) + "Aa1!")
    send(other, "/register", "/register", email="bob@example.org", **credentials)
    send(other, "/login", "/login", **credentials)
    with app.app_context():
        bob = db.session.get(User, 2)
        otp = authenticator(bob).now()
    assert send(other, "/mfa", "/mfa", recovery_code=codes[0]).location == "/mfa"
    extract(send(other, "/mfa", "/mfa", code=otp))
    send(client, "/files/upload", file=(io.BytesIO(b"owned by Alice"), "report.txt"))
    blob, = folder.glob("*.enc")
    return other, f"/files/{blob.stem}"


def grant(client, path, username="bob", seconds=60):
    return send(client, path + "/share", username=username, seconds=str(seconds))


def test_download_only_revoke_and_events(app, client, pair):
    bob, path = pair
    url = path + "/download"
    assert bob.get(url).status_code == 404
    assert client.post(path + "/share").status_code == 400
    assert grant(client, path, "BOB").status_code == 302
    assert b"bob" in client.get(path + "/share").data
    assert b"Shared with me" in bob.get("/dashboard").data
    assert bob.get(url).data == b"owned by Alice"
    assert bob.get(path + "/share").status_code == 404
    for action in ("/share", "/delete", "/revoke/2"):
        assert send(bob, path + action).status_code == 404
    assert client.post(path + "/revoke/2").status_code == 400
    assert send(client, path + "/revoke/2").status_code == 302
    assert bob.get(url).status_code == 404 and b"report.txt" not in bob.get("/dashboard").data
    assert client.get(url).data == b"owned by Alice"
    with app.app_context():
        events = set(db.session.scalars(db.select(AuditLog.event)))
        assert {"share_granted", "shared_download", "share_revoked", "file_access_denied"} <= events


def test_expiry_and_renewal(client, pair, clock):
    bob, path = pair
    grant(client, path, seconds=3600)
    grant(client, path, seconds=60)
    clock(59)
    assert bob.get(path + "/download").status_code == 200
    clock(1)
    assert bob.get(path + "/download").status_code == 404
    assert b"report.txt" not in bob.get("/dashboard").data
    assert b"No active shares" in client.get(path + "/share").data


def test_expiry_during_read(app, client, pair, clock, monkeypatch):
    bob, path = pair
    grant(client, path)
    storage = app.extensions["storage"]
    read = storage.read

    def slow_read(file_id):
        clock(60)
        return read(file_id)

    monkeypatch.setattr(storage, "read", slow_read)
    response = bob.get(path + "/download")
    assert response.status_code == 404 and b"owned by Alice" not in response.data


def test_invalid_grants_and_deletion(app, client, pair):
    bob, path = pair
    for username, seconds in [("alice", 60), ("unknown", 60), ("bob", 0), ("bob", 604801)]:
        assert grant(client, path, username, seconds).status_code == 400
    assert bob.get(path + "/download").status_code == 404
    grant(client, path)
    assert send(client, path + "/delete").status_code == 302
    with app.app_context():
        assert db.session.scalar(db.select(FileShare)) is None


def test_admin_needs_explicit_grant(app, client, pair):
    bob, path = pair
    with app.app_context():
        db.session.get(User, 2).role = "admin"
        db.session.commit()
    assert bob.get("/admin/").status_code == 200
    assert bob.get(path + "/download").status_code == 404
    grant(client, path)
    assert bob.get(path + "/download").status_code == 200
    assert send(bob, path + "/delete").status_code == 404
    assert grant(bob, path).status_code == 404
