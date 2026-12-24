"""Envelope encryption for file contents and per-file keys."""
import secrets
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import current_app

from ..models import StoredFile


def configure_master(app):
    value = app.config.get("FILE_MASTER_KEY") or ""
    try:
        key = bytes.fromhex(value)
    except ValueError:
        key = b""
    others = (app.secret_key.lower(), app.config["TOTP_ENCRYPTION_KEY"].lower())
    if len(value) != 64 or len(key) != 32 or value.lower() in others:
        raise RuntimeError("Set an independent FILE_MASTER_KEY. See README.")
    app.extensions["file_cipher"] = AESGCM(key)


def context(record):
    return f"v1:{record.id}:{record.owner_id}:{record.size}:{record.filename}".encode()


def encrypt_file(owner_id, filename, data):
    record = StoredFile(id=str(uuid4()), owner_id=owner_id, filename=filename,
                        size=len(data), file_nonce=secrets.token_bytes(12),
                        key_nonce=secrets.token_bytes(12))
    aad = context(record)
    key = AESGCM.generate_key(bit_length=256)
    ciphertext = AESGCM(key).encrypt(record.file_nonce, data, b"file:" + aad)
    master = current_app.extensions["file_cipher"]
    record.wrapped_key = master.encrypt(record.key_nonce, key, b"key:" + aad)
    return record, ciphertext


def decrypt_file(record, ciphertext):
    if (len(record.file_nonce) != 12 or len(record.key_nonce) != 12
            or len(record.wrapped_key) != 48 or len(ciphertext) != record.size + 16):
        raise InvalidTag
    aad = context(record)
    master = current_app.extensions["file_cipher"]
    key = master.decrypt(record.key_nonce, record.wrapped_key, b"key:" + aad)
    return AESGCM(key).decrypt(record.file_nonce, ciphertext, b"file:" + aad)
