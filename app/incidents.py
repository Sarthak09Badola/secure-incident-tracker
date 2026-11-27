from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from flask_wtf import FlaskForm
from wtforms import SelectField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length
from app.audit import log_event
from app.decorators import can_access_incident, role_required
from app.extensions import db
from app.models import Incident

incidents_bp = Blueprint("incidents", __name__, url_prefix="/incidents")

SEVERITY_CHOICES = [
    ("low", "Low"),
    ("medium", "Medium"),
    ("high", "High"),
    ("critical", "Critical"),
]

STATUS_CHOICES = [
    ("open", "Open"),
    ("in-progress", "In Progress"),
    ("closed", "Closed"),
]


class IncidentForm(FlaskForm):
    title = StringField("Title", validators=[DataRequired(), Length(min=3, max=150)])
    description = TextAreaField("Description", validators=[DataRequired(), Length(min=5, max=5000)])
    severity = SelectField("Severity", choices=SEVERITY_CHOICES, validators=[DataRequired()])
    status = SelectField("Status", choices=STATUS_CHOICES, default="open", validators=[DataRequired()])
    submit = SubmitField("Save Incident")


@incidents_bp.route("", methods=["GET"])
@login_required
def list_incidents():
    q = request.args.get("q", "").strip()
    query = Incident.query

    if current_user.role != "admin":
        query = query.filter_by(owner_id=current_user.id)

    if q:
        pattern = f"%{q}%"
        query = query.filter(
            (Incident.title.ilike(pattern)) | (Incident.description.ilike(pattern))
        )

    incidents = query.order_by(Incident.created_at.desc()).all()
    return render_template("incidents_list.html", incidents=incidents, q=q)


@incidents_bp.route("/new", methods=["GET", "POST"])
@login_required
@role_required("analyst", "admin")
def create_incident():
    form = IncidentForm()
    if form.validate_on_submit():
        incident = Incident(
            title=form.title.data.strip(),
            description=form.description.data.strip(),
            severity=form.severity.data,
            status=form.status.data,
            owner_id=current_user.id,
        )
        db.session.add(incident)
        db.session.commit()
        log_event("incident_create", user_id=current_user.id, target=f"incident:{incident.id}")
        flash("Incident created.", "success")
        return redirect(url_for("incidents.view_incident", incident_id=incident.id))

    return render_template("incident_form.html", form=form, heading="New Incident")


@incidents_bp.route("/<int:incident_id>", methods=["GET"])
@login_required
def view_incident(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    if not can_access_incident(incident):
        log_event("access_denied", user_id=current_user.id, target=f"incident:{incident.id}")
        abort(403)
    return render_template("incident_detail.html", incident=incident)


@incidents_bp.route("/<int:incident_id>/edit", methods=["GET", "POST"])
@login_required
def edit_incident(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    if not can_access_incident(incident):
        log_event("access_denied", user_id=current_user.id, target=f"incident:{incident.id}")
        abort(403)

    form = IncidentForm(obj=incident)
    if form.validate_on_submit():
        incident.title = form.title.data.strip()
        incident.description = form.description.data.strip()
        incident.severity = form.severity.data
        incident.status = form.status.data
        db.session.commit()
        log_event("incident_edit", user_id=current_user.id, target=f"incident:{incident.id}")
        flash("Incident updated.", "success")
        return redirect(url_for("incidents.view_incident", incident_id=incident.id))

    return render_template("incident_form.html", form=form, heading=f"Edit Incident #{incident.id}")


@incidents_bp.route("/<int:incident_id>/close", methods=["POST"])
@login_required
def close_incident(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    if not can_access_incident(incident):
        log_event("access_denied", user_id=current_user.id, target=f"incident:{incident.id}")
        abort(403)

    incident.status = "closed"
    db.session.commit()
    log_event("incident_close", user_id=current_user.id, target=f"incident:{incident.id}")
    flash("Incident closed.", "info")
    return redirect(url_for("incidents.view_incident", incident_id=incident.id))


@incidents_bp.route("/<int:incident_id>/delete", methods=["POST"])
@login_required
@role_required("admin")
def delete_incident(incident_id):
    incident = db.get_or_404(Incident, incident_id)
    db.session.delete(incident)
    db.session.commit()
    log_event("incident_delete", user_id=current_user.id, target=f"incident:{incident_id}")
    flash("Incident deleted.", "info")
    return redirect(url_for("incidents.list_incidents"))
