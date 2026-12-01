from datetime import datetime, timedelta, timezone
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask import Blueprint, flash, redirect, render_template, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp, ValidationError
from app.audit import log_event
from app.extensions import db, limiter
from app.models import User

auth_bp = Blueprint("auth", __name__)
ph = PasswordHasher()

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

COMMON_PASSWORDS = {
    "password1234",
    "password12345",
    "123456789012",
    "qwerty123456",
    "letmein12345",
    "welcome12345",
    "administrator",
    "changeme1234",
    "iloveyou1234",
    "football1234",
    "securetrack123",
}


class RegisterForm(FlaskForm):
    username = StringField(
        "Username",
        validators=[
            DataRequired(),
            Length(min=3, max=64),
            Regexp(r"^[A-Za-z0-9_.-]+$", message="Letters, numbers, _, ., and - only."),
        ],
    )
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=120)])
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(),
            Length(min=12, max=128, message="Password must be at least 12 characters (NIST 800-63B)."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[DataRequired(), EqualTo("password", message="Passwords must match.")],
    )
    submit = SubmitField("Register")

    def validate_password(self, field):
        if field.data and field.data.strip().lower() in COMMON_PASSWORDS:
            raise ValidationError("That password is too common. Please choose a stronger passphrase.")


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired(), Length(max=64)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    submit = SubmitField("Log In")


def _as_utc(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    form = RegisterForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        email = form.email.data.strip().lower()

        existing = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()
        if existing:
            flash("An account with that username or email already exists.", "danger")
            return render_template("register.html", form=form)

        user = User(
            username=username,
            email=email,
            password_hash=ph.hash(form.password.data),
            role="analyst",
            is_active=True,
        )
        db.session.add(user)
        db.session.commit()
        log_event("register", user_id=user.id, target=user.username)
        flash("Account created. Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data.strip()
        user = User.query.filter_by(username=username).first()
        now = datetime.now(timezone.utc)

        if user and not user.is_active:
            log_event("login_disabled", user_id=user.id, target=username)
            flash("Invalid username or password.", "danger")
            return render_template("login.html", form=form)

        if user and user.locked_until and _as_utc(user.locked_until) > now:
            log_event("login_locked", user_id=user.id, target=username)
            flash("Account is temporarily locked. Try again later.", "danger")
            return render_template("login.html", form=form)

        if user:
            try:
                ph.verify(user.password_hash, form.password.data)
            except VerifyMismatchError:
                user.failed_attempts += 1
                if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
                    user.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
                    log_event("account_locked", user_id=user.id, target=username)
                else:
                    log_event("login_failed", user_id=user.id, target=username)
                db.session.commit()
                flash("Invalid username or password.", "danger")
                return render_template("login.html", form=form)

            user.failed_attempts = 0
            user.locked_until = None
            db.session.commit()

            session.clear()
            login_user(user)
            session.permanent = True
            log_event("login_success", user_id=user.id, target=username)
            return redirect(url_for("index"))

        log_event("login_failed", user_id=None, target=username)
        flash("Invalid username or password.", "danger")

    return render_template("login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    log_event("logout", user_id=current_user.id, target=current_user.username)
    logout_user()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))