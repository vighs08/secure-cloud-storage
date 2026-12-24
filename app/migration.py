"""Idempotent, additive upgrades for SQLite installations."""
from .extensions import db


def upgrade_schema():
    with db.engine.connect() as connection:
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        # New tables and upgrades share one transaction, including on first boot.
        db.metadata.create_all(connection)
        columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(users)")}
        if "totp_encrypted" not in columns:
            connection.exec_driver_sql("ALTER TABLE users ADD COLUMN totp_encrypted BLOB")
        if "last_totp_step" not in columns:
            connection.exec_driver_sql("ALTER TABLE users ADD COLUMN last_totp_step INTEGER")
        if "role" not in columns:
            connection.exec_driver_sql("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
        if "enabled" not in columns:
            connection.exec_driver_sql("ALTER TABLE users ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT 1")
        if "session_version" not in columns:
            connection.exec_driver_sql("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0")
        files = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(files)")}
        if "backend" not in files:
            connection.exec_driver_sql("ALTER TABLE files ADD COLUMN backend TEXT NOT NULL DEFAULT 'local'")
        connection.commit()
