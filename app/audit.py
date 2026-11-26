from flask import request
from app.extensions import db
from app.models import AuditLog


def log_event(action, user_id=None, target=None):
    ip = request.remote_addr or "unknown"
    entry = AuditLog(
        user_id=user_id,
        action=action,
        target=target,
        ip=ip,
    )
    db.session.add(entry)
    db.session.commit()
