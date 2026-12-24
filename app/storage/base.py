from typing import Protocol


class Storage(Protocol):
    def put(self, file_id: str, ciphertext: bytes) -> None:
        """Create exclusively. Clean up partial writes on failure."""
        ...

    def read(self, file_id: str) -> bytes: ...

    def delete(self, file_id: str) -> None: ...
