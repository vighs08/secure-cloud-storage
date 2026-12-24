import time
from datetime import datetime, timezone

from ..extensions import db
from ..models import FileShare, StoredFile, User

PERIODS = {60: "1 minute", 3600: "1 hour", 86400: "1 day", 604800: "7 days"}


def active_for(recipient_id):
    return (FileShare.recipient_id == recipient_id, FileShare.expires_at > int(time.time()))


def shared_files(recipient_id):
    query = (db.select(StoredFile, User.username, FileShare.expires_at)
             .join(FileShare, FileShare.file_id == StoredFile.id)
             .join(User, StoredFile.owner_id == User.id)
             .where(*active_for(recipient_id)).order_by(FileShare.expires_at))
    return db.session.execute(query).all()


def can_download(record, user_id):
    if record.owner_id == user_id:
        return True
    query = db.select(FileShare.file_id).where(FileShare.file_id == record.id, *active_for(user_id))
    return db.session.scalar(query) is not None


def utc_time(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
