from functools import wraps
from flask import abort
from flask_login import current_user
from app.audit import log_event


def role_required(*roles):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(401)
            if current_user.role not in roles:
                log_event(
                    "access_denied",
                    user_id=current_user.id,
                    target=f"required={','.join(roles)}",
                )
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def can_access_incident(incident):
    if not current_user.is_authenticated:
        return False
    return current_user.role == "admin" or incident.owner_id == current_user.id
