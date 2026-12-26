import io
import re
import secrets
from pathlib import Path
from uuid import UUID

import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy.exc import SQLAlchemyError

from app import create_app
from app.extensions import db
from app.models import StoredFile, User
from app.services.encryption import context, decrypt_file, encrypt_file
from app.services.totp import authenticator
from app.uploads import MAX_BYTES, UploadBuffer


@pytest.mark.parametrize("shared", [False, True])
def test_master_key_required_and_independent(shared):
    secret = secrets.token_hex(32)
    with pytest.raises(RuntimeError, match="FILE_MASTER_KEY"):
        create_app({"SECRET_KEY": secret, "TOTP_ENCRYPTION_KEY": secrets.token_hex(32),
                    "FILE_MASTER_KEY": secret if shared else ""})


@pytest.fixture
def signed_in(post, account, clock, otp):
    post("/login", **account)
    assert b"Save your recovery codes" in post("/mfa", code=otp()).data


def token(client):
    page = client.get("/dashboard")
    return re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)[1].decode()


@pytest.fixture
def upload(client, signed_in):
    def send(data=b"private notes", name="notes.txt"):
        return client.post("/files/upload", data={
            "csrf_token": token(client), "file": (io.BytesIO(data), name)})
    return send


@pytest.fixture
def stored(upload, folder):
    assert upload().location == "/dashboard"
    return next(folder.glob("*.enc"))


def test_round_trip_and_delete(stored, client, app):
    assert UUID(stored.stem).version == 4
    assert b"private notes" not in stored.read_bytes()
    assert b"notes.txt" in client.get("/dashboard").data
    path = f"/files/{stored.stem}"
    result = client.get(path + "/download")
    assert result.data == b"private notes"
    assert "attachment" in result.headers["Content-Disposition"]
    assert client.post(path + "/delete").status_code == 400
    assert client.post(path + "/delete", data={"csrf_token": token(client)}).location == "/dashboard"
    assert not stored.exists()
    assert client.get(path + "/download").status_code == 404
    with app.app_context():
        assert db.session.get(StoredFile, stored.stem) is None


def test_envelope_and_binding(app):
    with app.app_context():
        a, data = encrypt_file(1, "same", b"same")
        b, other = encrypt_file(1, "same", b"same")
        master = app.extensions["file_cipher"]
        def unwrap(row):
            return master.decrypt(row.key_nonce, row.wrapped_key, b"key:" + context(row))
        assert unwrap(a) != unwrap(b)
        assert len({a.file_nonce, a.key_nonce, b.file_nonce, b.key_nonce}) == 4
        assert data != other
        assert decrypt_file(a, data) == b"same"
        a.owner_id = 2
        with pytest.raises(InvalidTag):
            decrypt_file(a, data)
        a.owner_id = 1
        a.id = b.id
        with pytest.raises(InvalidTag):
            decrypt_file(a, data)


@pytest.mark.parametrize("part", ["contents", "tag", "truncate", "wrapped_key", "key_nonce", "file_nonce"])
def test_tamper_blocks_entire_download(app, stored, client, part):
    if part in ("contents", "tag", "truncate"):
        blob = bytearray(stored.read_bytes())
        if part == "truncate":
            blob.pop()
        else:
            blob[0 if part == "contents" else -1] ^= 1
        stored.write_bytes(blob)
    else:
        with app.app_context():
            row = db.session.get(StoredFile, stored.stem)
            value = getattr(row, part)
            setattr(row, part, bytes([value[0] ^ 1]) + value[1:])
            db.session.commit()
    result = client.get(f"/files/{stored.stem}/download", headers={"Range": "bytes=0-4"})
    assert result.status_code == 409 and b"Integrity check failed" in result.data
    assert "Content-Disposition" not in result.headers and b"private" not in result.data


def test_swapped_files_and_envelopes(stored, folder, upload, client, app):
    upload(b"another value")
    other, = set(folder.glob("*.enc")) - {stored}
    first, second = stored.read_bytes(), other.read_bytes()
    stored.write_bytes(second)
    other.write_bytes(first)
    for path in (stored, other):
        assert client.get(f"/files/{path.stem}/download").status_code == 409
    # Even copying the other envelope along with its blob must fail.
    with app.app_context():
        row = db.session.get(StoredFile, stored.stem)
        source = db.session.get(StoredFile, other.stem)
        envelope = (source.key_nonce, source.file_nonce, source.wrapped_key)
        source.key_nonce = b"x" * 12
        db.session.flush()
        row.key_nonce, row.file_nonce, row.wrapped_key = envelope
        db.session.commit()
    assert client.get(f"/files/{stored.stem}/download").status_code == 409


def test_other_user_and_pending_session(stored, post, client, app, account):
    path = f"/files/{stored.stem}"
    post("/logout")
    post("/login", **account)
    assert client.get(path + "/download").location == "/login"
    pending = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', client.get("/mfa").data)[1]
    for url in (path + "/delete", "/files/upload"):
        assert client.post(url, data={"csrf_token": pending.decode()}).location == "/login"
    bob = dict(username="bob", password=account["password"])
    post("/register", **bob, email="bob@example.org")
    post("/login", **bob)
    with app.app_context():
        user = db.session.scalar(db.select(User).where(User.username == "bob"))
        code = authenticator(user).now()
    assert b"Save your recovery codes" in post("/mfa", code=code).data
    assert b"notes.txt" not in client.get("/dashboard").data
    assert client.get(path + "/download").status_code == 404
    assert client.post(path + "/delete", data={"csrf_token": token(client)}).status_code == 404
    assert stored.exists()


def test_unsafe_names(upload, client, folder):
    assert upload(name="../../").status_code == 400
    assert upload(name="../../<script> notes.txt").location == "/dashboard"
    assert b"script_notes.txt" in client.get("/dashboard").data
    blob, = folder.iterdir()
    assert UUID(blob.stem).version == 4
    result = client.get(f"/files/{blob.stem}/download")
    assert "filename=script_notes.txt" in result.headers["Content-Disposition"]


@pytest.mark.parametrize("extra", [0, 1, 70000])
def test_limit_in_memory(client, signed_in, folder, extra, monkeypatch):
    # Raw multipart avoids the test client's own temporary upload encoder.
    size = MAX_BYTES + extra
    body = (b'--demo\r\nContent-Disposition: form-data; name="file"; filename="file.bin"\r\n\r\n'
            + b"A" * size + b"\r\n--demo--\r\n")
    writes = []
    original = UploadBuffer.write
    def track(stream, chunk):
        assert isinstance(stream, io.BytesIO)
        writes.append(len(chunk))
        return original(stream, chunk)
    monkeypatch.setattr(UploadBuffer, "write", track)
    result = client.post("/files/upload", data=body, headers={"X-CSRFToken": token(client)},
                         content_type="multipart/form-data; boundary=demo")
    if extra:
        assert result.status_code == 413
        assert not list(folder.iterdir())
    else:
        assert result.location == "/dashboard" and sum(writes) == size
        assert next(folder.iterdir()).stat().st_size == size + 16


def fail_commit():
    raise SQLAlchemyError("simulated commit failure")


@pytest.mark.parametrize("failure", ["partial", "commit", "flush"])
def test_save_failure_rollback(upload, app, folder, monkeypatch, failure):
    if failure == "partial":
        original = Path.open
        def short_write(path, mode="r", *args, **kwargs):
            stream = original(path, mode, *args, **kwargs)
            if mode == "xb":
                write = stream.write
                stream.write = lambda data: write(data[:5])
            return stream
        monkeypatch.setattr(Path, "open", short_write)
    else:
        monkeypatch.setattr(db.session, failure, fail_commit)
    assert upload().status_code == 503
    assert not list(folder.iterdir())
    with app.app_context():
        assert db.session.scalar(db.select(StoredFile)) is None


def test_delete_commit_failure(stored, app, client, monkeypatch):
    path = f"/files/{stored.stem}"
    # Restore commits before the next request writes its download audit event.
    with monkeypatch.context() as failure:
        failure.setattr(db.session, "commit", fail_commit)
        assert client.post(path + "/delete", data={"csrf_token": token(client)}).status_code == 503
    assert client.get(path + "/download").data == b"private notes"
