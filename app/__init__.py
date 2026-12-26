from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, render_template, request
from werkzeug.exceptions import HTTPException
from sqlalchemy import event

from .config import settings
from .extensions import csrf, db
from .routes.auth import auth
from .routes.mfa import mfa
from .migration import upgrade_schema
from .services.totp import configure_cipher
from .services.encryption import configure_master
from .routes.files import files
from .routes.admin import admin, promote_admin
from .uploads import MAX_BYTES, MemoryRequest
from .storage.local import LocalStorage
from .storage.s3 import S3Storage


def create_app(overrides=None):
    app = Flask(__name__)
    if overrides is None:
        load_dotenv(Path(app.root_path).parent / ".env")
    app.config.update(settings())
    app.config.update(overrides or {})
    if len(app.secret_key or "") < 32:
        raise RuntimeError("Generate SECRET_KEY using the README setup commands.")

    configure_cipher(app)
    configure_master(app)
    folder = app.config.get("STORAGE_DIR", Path(app.root_path).parent / "storage" / "encrypted")
    app.extensions["storage"] = LocalStorage(folder)
    backend = app.config["STORAGE_BACKEND"]
    if backend not in {"local", "s3"}:
        raise RuntimeError("STORAGE_BACKEND must be local or s3.")
    bucket, region = app.config["S3_BUCKET"], app.config["S3_REGION"]
    if bucket and region:
        app.extensions["s3_storage"] = S3Storage(bucket, region)
    elif backend == "s3":
        raise RuntimeError("S3 requires S3_BUCKET and S3_REGION.")
    app.request_class = MemoryRequest

    @app.before_request
    def upload_limit():
        if request.endpoint == "files.upload":
            request.max_content_length = MAX_BYTES + 64 * 1024  # multipart framing

    @app.errorhandler(HTTPException)
    def http_error(error):
        messages = {
            403: "Your account does not have access to this page.",
            404: "This page or file is unavailable. A shared link may have expired.",
            405: "This action is unavailable here. Return to the previous page and try again.",
            413: "Request too large. Upload one file of at most 10 MB.",
        }
        response = error.get_response()
        response.set_data(render_template("file_error.html", status=error.code,
                                          message=messages.get(error.code, error.description)))
        return response

    @app.errorhandler(500)
    def server_error(error):
        return render_template("file_error.html", status=500,
                               message="Something went wrong. Please try again later."), 500

    db.init_app(app)
    csrf.init_app(app)
    app.register_blueprint(auth)
    app.register_blueprint(mfa)
    app.register_blueprint(files)
    app.register_blueprint(admin)
    app.cli.add_command(promote_admin)
    with app.app_context():
        @event.listens_for(db.engine, "connect")
        def enforce_references(connection, _):
            connection.execute("PRAGMA foreign_keys=ON")

        upgrade_schema()

    @app.after_request
    def protect_pages(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    return app
