"""Prepare local demo keys without echoing or replacing existing values."""
import secrets
from pathlib import Path

from dotenv import dotenv_values, set_key


def prepare_keys():
    path = Path(__file__).with_name(".env")
    if not path.exists():
        path.write_bytes(path.with_name(".env.example").read_bytes())
    values = dotenv_values(path, interpolate=False)
    for name in ("SECRET_KEY", "TOTP_ENCRYPTION_KEY", "FILE_MASTER_KEY"):
        if not values.get(name):
            set_key(path, name, secrets.token_hex(32), quote_mode="never")


if __name__ == "__main__":
    prepare_keys()
