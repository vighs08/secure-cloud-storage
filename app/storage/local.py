from pathlib import Path
from uuid import UUID

from ..uploads import MAX_BYTES


class LocalStorage:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def path(self, file_id):
        return self.folder / f"{UUID(file_id)}.enc"

    def put(self, file_id, ciphertext):
        target = self.path(file_id)
        stream = target.open("xb")
        try:
            with stream:
                if stream.write(ciphertext) != len(ciphertext):
                    raise OSError("Incomplete ciphertext write")
        except Exception:
            target.unlink(missing_ok=True)
            raise

    def read(self, file_id):
        with self.path(file_id).open("rb") as stream:
            # Include the GCM tag and one extra byte to detect oversized blobs.
            return stream.read(MAX_BYTES + 17)

    def delete(self, file_id):
        self.path(file_id).unlink()
