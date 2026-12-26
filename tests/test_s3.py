import io
import re
import secrets
from unittest.mock import Mock
from uuid import uuid4

import pytest
from botocore.exceptions import ClientError

from app import create_app
from app.extensions import db
from app.models import StoredFile
from app.storage.s3 import PUBLIC_BLOCKS, S3Storage


@pytest.fixture
def aws(monkeypatch):
    client = Mock()
    client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {key: True for key in PUBLIC_BLOCKS}}
    monkeypatch.setattr("app.storage.s3.boto3.client", Mock(return_value=client))
    return client


def test_env_selection(folder, monkeypatch, aws):
    config = dict(SECRET_KEY=secrets.token_hex(32), TOTP_ENCRYPTION_KEY=secrets.token_hex(32),
                  FILE_MASTER_KEY=secrets.token_hex(32), STORAGE_DIR=folder,
                  SQLALCHEMY_DATABASE_URI="sqlite://")
    monkeypatch.setenv("STORAGE_BACKEND", "s3")
    monkeypatch.setenv("S3_REGION", "ap-south-1")
    monkeypatch.setenv("S3_BUCKET", "")
    with pytest.raises(RuntimeError, match="S3_BUCKET"):
        create_app(config)
    monkeypatch.setenv("S3_BUCKET", "example-bucket")
    app = create_app(config)
    assert app.extensions["s3_storage"].bucket == "example-bucket"
    assert app.config["STORAGE_BACKEND"] == "s3"
    aws.get_public_access_block.assert_not_called()


@pytest.mark.parametrize("flag", PUBLIC_BLOCKS)
def test_fail_closed(aws, flag):
    storage = S3Storage("example-bucket", "ap-south-1")
    aws.get_public_access_block.return_value["PublicAccessBlockConfiguration"][flag] = False
    for method, args in [(storage.put, (b"ciphertext",)), (storage.read, ()), (storage.delete, ())]:
        with pytest.raises(OSError):
            method(str(uuid4()), *args)
    aws.put_object.assert_not_called()
    aws.get_object.assert_not_called()
    aws.delete_object.assert_not_called()


@pytest.fixture
def send(app, post, account, otp, clock, client, aws):
    post("/login", **account)
    post("/mfa", code=otp())
    app.extensions["s3_storage"] = S3Storage("example-bucket", "ap-south-1")
    token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', client.get("/dashboard").data)[1].decode()

    def submit(path="/files/upload"):
        fields = {"csrf_token": token}
        if path == "/files/upload":
            fields["file"] = (io.BytesIO(b"private contents"), "secret.txt")
        return client.post(path, data=fields)
    return submit


def test_switch_and_encrypted_roundtrip(app, aws, send, folder, client):
    assert send().status_code == 302
    original, = folder.glob("*.enc")
    app.config["STORAGE_BACKEND"] = "s3"
    assert client.get(f"/files/{original.stem}/download").data == b"private contents"
    aws.get_object.assert_not_called()
    assert send().status_code == 302
    with app.app_context():
        file_id = db.session.scalar(db.select(StoredFile.id).where(StoredFile.backend == "s3"))
    obj = dict(Bucket="example-bucket", Key=f"encrypted/{file_id}.enc")
    blob = aws.put_object.call_args.kwargs["Body"]
    aws.put_object.assert_called_once_with(**obj, Body=blob, IfNoneMatch="*",
                                           ContentType="application/octet-stream")
    assert b"private contents" not in blob and len(blob) == len(b"private contents") + 16
    assert list(folder.iterdir()) == [original]
    app.config["STORAGE_BACKEND"] = "local"
    path = f"/files/{file_id}"
    aws.get_object.side_effect = [{"Body": io.BytesIO(value)} for value in (blob, blob[:-1], blob)]
    assert client.get(path + "/download").data == b"private contents"
    assert client.get(path + "/download").status_code == 409
    assert send(path + "/delete").status_code == 302
    aws.delete_object.assert_called_once_with(**obj)
    assert aws.get_public_access_block.call_count == 5


@pytest.mark.parametrize("operation", ["get_public_access_block", "put_object"])
def test_aws_errors_roll_back(app, send, aws, operation, folder):
    app.config["STORAGE_BACKEND"] = "s3"
    getattr(aws, operation).side_effect = ClientError({"Error": {"Code": "AccessDenied"}}, operation)
    assert send().status_code == 503
    assert not list(folder.iterdir())
    with app.app_context():
        assert db.session.scalar(db.select(StoredFile)) is None
