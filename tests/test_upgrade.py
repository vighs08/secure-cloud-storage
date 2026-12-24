import secrets
import sqlite3

from app import create_app
from app.extensions import db
from app.models import StoredFile, User, RecoveryCode, FileShare
from app.services.encryption import decrypt_file, encrypt_file


def test_existing_encrypted_file_survives_upgrade(app, folder):
    path = folder / "stage3.db"
    with app.app_context():
        record, blob = encrypt_file(7, "project.txt", b"kept")
        app.extensions["storage"].put(record.id, blob)
        config = {key: app.config[key] for key in ("SECRET_KEY", "TOTP_ENCRYPTION_KEY", "FILE_MASTER_KEY")}
    config.update(SQLALCHEMY_DATABASE_URI=f"sqlite:///{path.as_posix()}", STORAGE_DIR=folder,
                  STORAGE_BACKEND="s3", S3_BUCKET="example-bucket", S3_REGION="ap-south-1")
    old = sqlite3.connect(path)
    with old:
        old.execute("""CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT,
            password_hash TEXT, failed_attempts INTEGER, locked_until INTEGER,
            totp_encrypted BLOB, last_totp_step INTEGER)""")
        old.execute("INSERT INTO users VALUES (7, 'old', 'old@example.org', 'hash', 2, 0, ?, 100)",
                    (secrets.token_bytes(60),))
        old.execute("""CREATE TABLE files (id TEXT PRIMARY KEY, owner_id INTEGER, filename TEXT,
            size INTEGER, file_nonce BLOB, key_nonce BLOB, wrapped_key BLOB)""")
        old.execute("INSERT INTO files VALUES (?,?,?,?,?,?,?)",
                    (record.id, 7, record.filename, record.size, record.file_nonce,
                     record.key_nonce, record.wrapped_key))
    old.close()
    for _ in range(2):
        upgraded = create_app(config)
        with upgraded.app_context():
            user = db.session.get(User, 7)
            assert user.role == "user" and user.enabled and user.failed_attempts == 2
            assert user.last_totp_step == 100
            assert db.session.scalar(db.select(RecoveryCode)) is None
            assert db.session.scalar(db.select(FileShare)) is None
            row = db.session.get(StoredFile, record.id)
            assert row.backend == "local"
            assert decrypt_file(row, upgraded.extensions["storage"].read(row.id)) == b"kept"
            db.session.remove()
            db.engine.dispose()
