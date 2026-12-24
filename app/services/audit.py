"""Store only application-defined event names and internal identifiers."""
from ..extensions import db
from ..models import AuditLog


def audit(event, actor_id=None, *, target_id=None, file_id=None):
    # Callers commit this entry together with the action it describes.
    db.session.add(AuditLog(event=event, actor_id=actor_id, target_id=target_id, file_id=file_id))
