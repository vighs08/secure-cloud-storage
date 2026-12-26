import time
from io import BytesIO

from cryptography.exceptions import InvalidTag
from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, send_file, url_for)
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.dialects.sqlite import insert
from werkzeug.utils import secure_filename

from ..extensions import db
from ..models import FileShare, StoredFile, User
from ..services.sharing import PERIODS, can_download, utc_time
from ..services.audit import audit
from ..services.encryption import decrypt_file, encrypt_file
from ..storage.base import Storage
from ..uploads import MAX_BYTES
from .auth import verified_user

files = Blueprint("files", __name__, url_prefix="/files")
files.add_app_template_filter(utc_time, "utc_time")


@files.before_request
def require_mfa():
    g.user = verified_user()
    if not g.user:
        return redirect(url_for("auth.login"))


def authorized_file(file_id, *, download_only=False):
    record = db.session.get(StoredFile, str(file_id))
    if not record or (record.owner_id != g.user.id and
                      not (download_only and can_download(record, g.user.id))):
        audit("file_access_denied", g.user.id, file_id=str(file_id))
        db.session.commit()
        abort(404)
    return record


@files.route("/<uuid:file_id>/share", methods=["GET", "POST"])
def share(file_id):
    record = authorized_file(file_id)
    now = int(time.time())
    if request.method == "POST":
        name = request.form.get("username", "").strip().lower()
        seconds = request.form.get("seconds", type=int)
        recipient = db.session.scalar(db.select(User).where(User.username == name))
        if seconds not in PERIODS or not recipient or not recipient.enabled or recipient.id == g.user.id:
            audit("share_denied", g.user.id, file_id=record.id)
            db.session.commit()
            abort(400, "Choose another active account and a listed duration.")
        expires = now + seconds
        grant = insert(FileShare).values(file_id=record.id, recipient_id=recipient.id, expires_at=expires)
        db.session.execute(grant.on_conflict_do_update(
            index_elements=["file_id", "recipient_id"], set_={"expires_at": expires}))
        audit("share_granted", g.user.id, target_id=recipient.id, file_id=record.id)
        db.session.commit()
        flash("Download access granted.", "success")
        return redirect(url_for("files.share", file_id=file_id))

    grants = db.session.execute(
        db.select(FileShare, User.username).join(User, FileShare.recipient_id == User.id)
        .where(FileShare.file_id == record.id, FileShare.expires_at > now)
        .order_by(FileShare.expires_at)).all()
    return render_template("share.html", file=record, grants=grants, periods=PERIODS)


@files.post("/<uuid:file_id>/revoke/<int:recipient_id>")
def revoke(file_id, recipient_id):
    record = authorized_file(file_id)
    grant = db.get_or_404(FileShare, (record.id, recipient_id))
    db.session.delete(grant)
    audit("share_revoked", g.user.id, target_id=recipient_id, file_id=record.id)
    db.session.commit()
    flash("Download access revoked.", "success")
    return redirect(url_for("files.share", file_id=file_id))


def storage(backend) -> Storage:
    if backend == "local":
        return current_app.extensions["storage"]
    if backend == "s3" and "s3_storage" in current_app.extensions:
        return current_app.extensions["s3_storage"]
    raise OSError("File backend unavailable.")


@files.errorhandler(OSError)
@files.errorhandler(SQLAlchemyError)
def unavailable(error):
    db.session.rollback()
    if isinstance(error, OSError) and g.get("user"):
        audit("storage_failure", g.user.id)
        db.session.commit()
    return render_template("file_error.html", status=503, message="File service unavailable. Try again later."), 503


@files.post("/upload")
def upload():
    item = request.files.get("file")
    if not item or len(list(request.files.items(multi=True))) != 1:
        abort(400, "Choose one file.")
    name = secure_filename(item.filename)
    if not name or len(name) > 200:
        abort(400, "Choose a shorter filename with letters or numbers.")
    data = item.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        abort(413)
    record, ciphertext = encrypt_file(g.user.id, name, data)
    record.backend = current_app.config["STORAGE_BACKEND"]
    destination = storage(record.backend)
    file_id = record.id
    saved = False
    try:
        db.session.add(record)
        audit("upload", g.user.id, file_id=file_id)
        db.session.flush()  # Check constraints before creating the blob.
        destination.put(file_id, ciphertext)
        saved = True
        db.session.commit()
    except Exception:
        db.session.rollback()
        if saved:
            destination.delete(file_id)
        raise
    flash("File encrypted and saved.", "success")
    return redirect(url_for("auth.dashboard"))


@files.get("/<uuid:file_id>/download")
def download(file_id):
    record = authorized_file(file_id, download_only=True)
    try:
        plaintext = decrypt_file(record, storage(record.backend).read(record.id))
    except InvalidTag:
        audit("integrity_failure", g.user.id, file_id=record.id)
        db.session.commit()
        return render_template("file_error.html", status=409, message="Integrity check failed. Download blocked."), 409
    if record.owner_id != g.user.id:
        # A slow storage read can outlast a grant. Check again before releasing bytes.
        authorized_file(file_id, download_only=True)
        audit("shared_download", g.user.id, target_id=record.owner_id, file_id=record.id)
    else:
        audit("download", g.user.id, file_id=record.id)
    db.session.commit()
    response = send_file(BytesIO(plaintext), as_attachment=True, download_name=record.filename,
                         mimetype="application/octet-stream", conditional=False)
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@files.post("/<uuid:file_id>/delete")
def delete(file_id):
    record = authorized_file(file_id)
    identifier = record.id
    destination = storage(record.backend)
    ciphertext = destination.read(identifier)
    removed = False
    try:
        db.session.delete(record)
        audit("delete", g.user.id, file_id=identifier)
        db.session.flush()
        destination.delete(identifier)
        removed = True
        db.session.commit()
    except Exception:
        db.session.rollback()
        if removed:
            destination.put(identifier, ciphertext)
        raise
    flash("File deleted.", "success")
    return redirect(url_for("auth.dashboard"))
