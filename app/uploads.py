from io import BytesIO

from flask import Request
from werkzeug.exceptions import RequestEntityTooLarge

MAX_BYTES = 10 * 1024 * 1024


class UploadBuffer(BytesIO):
    def write(self, data):
        if self.tell() + len(data) > MAX_BYTES:
            raise RequestEntityTooLarge()
        return super().write(data)


class MemoryRequest(Request):
    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        # Replace Werkzeug's default spool before CSRF or routes parse the form.
        return UploadBuffer()
