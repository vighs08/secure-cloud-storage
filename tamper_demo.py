"""Run the real Flask routes against a disposable database and ciphertext copy."""
import argparse
import io
import re
import secrets
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from app import create_app
from app.extensions import db
from app.models import User
from app.services.totp import authenticator
from app.storage.local import LocalStorage


def demonstrate(folder, interactive):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": secrets.token_hex(32),
        "TOTP_ENCRYPTION_KEY": secrets.token_hex(32),
        "FILE_MASTER_KEY": secrets.token_hex(32),
        "SESSION_COOKIE_SECURE": False,
        "SQLALCHEMY_DATABASE_URI": "sqlite://",
        "STORAGE_DIR": folder / "original",
        "STORAGE_BACKEND": "local",
    })
    client = app.test_client()

    def submit(path, **data):
        page = client.get("/dashboard" if path == "/files/upload" else path)
        token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)
        data["csrf_token"] = token[1].decode()
        if client.post(path, data=data).status_code != 302:
            raise RuntimeError("Demo request failed")

    credentials = dict(username="demo", password=secrets.token_hex(16) + "Aa1!")
    submit("/register", email="demo@example.org", **credentials)
    submit("/login", **credentials)
    with app.app_context():
        totp = authenticator(db.session.scalar(db.select(User)))
    # Obtain the form first so the code cannot expire while generating the QR.
    page = client.get("/mfa")
    token = re.search(rb'name="csrf_token"[^>]*value="([^"]+)"', page.data)
    response = client.post("/mfa", data=dict(csrf_token=token[1].decode(), code=totp.now()))
    if b"Save your recovery codes" not in response.data:
        raise RuntimeError("Demo verification failed. Run again.")

    sample = b"Disposable integrity demonstration"
    submit("/files/upload", file=(io.BytesIO(sample), "demo.txt"))
    original, = (folder / "original").glob("*.enc")
    sandbox = LocalStorage(folder / "copy")
    copy = sandbox.path(original.stem)
    shutil.copyfile(original, copy)
    app.extensions["storage"] = sandbox
    url = f"/files/{original.stem}/download"
    initial = client.get(url)
    if initial.status_code != 200 or initial.data != sample:
        raise RuntimeError("Initial download failed")
    print("Original copy verified. HTTP 200")
    try:
        if interactive:
            input("Press Enter to flip one bit in the disposable ciphertext copy. ")
        altered = bytearray(copy.read_bytes())
        altered[0] ^= 1
        copy.write_bytes(altered)
        blocked = client.get(url)
        if blocked.status_code != 409 or b"Integrity check failed" not in blocked.data or sample in blocked.data:
            raise RuntimeError("Expected an integrity failure")
        print("Integrity check failed. Download blocked. HTTP 409")
        if interactive:
            input("Press Enter to restore the copy from the untouched encrypted original. ")
    finally:
        shutil.copyfile(original, copy)
    restored = client.get(url)
    if restored.status_code != 200 or restored.data != sample:
        raise RuntimeError("Restored download did not match")
    print("Restored copy verified byte for byte. HTTP 200")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--automatic", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(dir=Path(__file__).parent) as directory:
        demonstrate(Path(directory), not args.automatic)
