from flask import Blueprint, flash, redirect, render_template, url_for
from flask_login import current_user, login_required
from app.audit import log_event
from app.decorators import role_required
from app.extensions import db
from app.models import AuditLog, User

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/users", methods=["GET"])
@login_required
@role_required("admin")
def list_users():
    users = User.query.order_by(User.id.asc()).all()
    return render_template("admin_users.html", users=users)


@admin_bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@login_required
@role_required("admin")
def toggle_active(user_id):
    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("You cannot disable your own admin account.", "danger")
        return redirect(url_for("admin.list_users"))

    user.is_active = not user.is_active
    db.session.commit()
    state = "enabled" if user.is_active else "disabled"
    log_event("user_toggle_active", user_id=current_user.id, target=f"user:{user.username}:{state}")
    flash(f"User {user.username} {state}.", "info")
    return redirect(url_for("admin.list_users"))


@admin_bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@login_required
@role_required("admin")
def unlock_user(user_id):
    user = db.get_or_404(User, user_id)
    user.failed_attempts = 0
    user.locked_until = None
    db.session.commit()
    log_event("user_unlock", user_id=current_user.id, target=f"user:{user.username}")
    flash(f"User {user.username} unlocked.", "success")
    return redirect(url_for("admin.list_users"))


@admin_bp.route("/audit", methods=["GET"])
@login_required
@role_required("admin")
def view_audit():
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(100).all()
    return render_template("admin_audit.html", logs=logs)
