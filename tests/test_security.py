from datetime import timedelta
import pytest
from argon2 import PasswordHasher
from flask import session, url_for
from app import create_app
from app.config import DEV_FALLBACK_KEY, ProductionConfig
from app.extensions import db
from app.models import Incident, User

ph = PasswordHasher()


@pytest.fixture
def app():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def _url(app, endpoint, **values):
    with app.test_request_context():
        return url_for(endpoint, **values)


def _create_user(app, username, email, password, role="analyst"):
    with app.app_context():
        user = User(
            username=username,
            email=email,
            password_hash=ph.hash(password),
            role=role,
            is_active=True,
        )
        db.session.add(user)
        db.session.commit()
        return user.id


def _login(client, app, username, password):
    return client.post(
        _url(app, "auth.login"),
        data={"username": username, "password": password},
        follow_redirects=True,
    )


def test_security_headers_present(client):
    resp = client.get("/")
    assert "Content-Security-Policy" in resp.headers
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "Referrer-Policy" in resp.headers
    assert "Permissions-Policy" in resp.headers


def test_custom_404_error_page(client):
    resp = client.get("/this-route-does-not-exist")
    assert resp.status_code == 404
    assert b"404" in resp.data


def test_weak_password_rejected(client, app):
    resp = client.post(
        _url(app, "auth.register"),
        data={
            "username": "weakuser",
            "email": "weak@example.com",
            "password": "short",
            "confirm_password": "short",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    with app.app_context():
        assert User.query.filter_by(username="weakuser").first() is None


def test_common_password_rejected(client, app):
    resp = client.post(
        _url(app, "auth.register"),
        data={
            "username": "commonuser",
            "email": "common@example.com",
            "password": "password1234",
            "confirm_password": "password1234",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"too common" in resp.data.lower()
    with app.app_context():
        assert User.query.filter_by(username="commonuser").first() is None


def test_idor_blocked_between_analysts(client, app):
    u1_id = _create_user(app, "analyst1", "a1@example.com", "StrongPassword123!")
    _create_user(app, "analyst2", "a2@example.com", "StrongPassword123!")

    with app.app_context():
        inc = Incident(
            title="Private Incident",
            description="Sensitive details for analyst1 only.",
            severity="high",
            status="open",
            owner_id=u1_id,
        )
        db.session.add(inc)
        db.session.commit()
        inc_id = inc.id

    _login(client, app, "analyst2", "StrongPassword123!")
    resp = client.get(f"/incidents/{inc_id}")
    assert resp.status_code == 403


def test_analyst_cannot_access_admin_routes(client, app):
    _create_user(app, "analyst1", "a1@example.com", "StrongPassword123!")
    _login(client, app, "analyst1", "StrongPassword123!")

    assert client.get("/admin/users").status_code == 403
    assert client.get("/admin/audit").status_code == 403


def test_xss_payload_is_escaped(client, app):
    u1_id = _create_user(app, "analyst1", "a1@example.com", "StrongPassword123!")
    payload = "<script>alert('xss')</script>"

    with app.app_context():
        inc = Incident(
            title="XSS Test",
            description=payload,
            severity="medium",
            status="open",
            owner_id=u1_id,
        )
        db.session.add(inc)
        db.session.commit()
        inc_id = inc.id

    _login(client, app, "analyst1", "StrongPassword123!")
    resp = client.get(f"/incidents/{inc_id}")
    assert resp.status_code == 200
    assert b"<script>alert('xss')</script>" not in resp.data
    assert b"&lt;script&gt;" in resp.data


def test_csrf_enforced_when_enabled():
    app = create_app("testing")
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        db.create_all()
        client = app.test_client()
        resp = client.post(
            _url(app, "auth.login"),
            data={"username": "admin", "password": "SomePassword123!"},
        )
        assert resp.status_code == 400
        db.session.remove()
        db.drop_all()


def test_account_lockout_after_failed_attempts(client, app):
    _create_user(app, "lockuser", "lock@example.com", "CorrectPassword123!")

    for _ in range(5):
        _login(client, app, "lockuser", "WrongPassword123!")

    with app.app_context():
        user = User.query.filter_by(username="lockuser").first()
        assert user.failed_attempts >= 5
        assert user.locked_until is not None

    # 6th attempt with the correct password must still be blocked while locked
    resp = _login(client, app, "lockuser", "CorrectPassword123!")
    assert b"locked" in resp.data.lower()


def test_sqli_payloads_treated_as_plain_text(client, app):
    u1_id = _create_user(app, "analyst1", "a1@example.com", "StrongPassword123!")
    _create_user(app, "analyst2", "a2@example.com", "StrongPassword123!")

    with app.app_context():
        inc = Incident(
            title="Confidential Breach",
            description="Only analyst1 should see this.",
            severity="critical",
            status="open",
            owner_id=u1_id,
        )
        db.session.add(inc)
        db.session.commit()

    # SQLi on login must not authenticate
    resp = _login(client, app, "' OR '1'='1", "' OR '1'='1")
    assert b"Confidential Breach" not in resp.data

    # SQLi on incident search (?q=) must not bypass ownership filter
    _login(client, app, "analyst2", "StrongPassword123!")
    resp = client.get("/incidents?q=' OR '1'='1")
    assert resp.status_code == 200
    assert b"Confidential Breach" not in resp.data


def test_production_rejects_default_secret_key(monkeypatch):
    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", DEV_FALLBACK_KEY)
    with pytest.raises(RuntimeError):
        create_app("production")


def test_session_idle_timeout_policy(client, app):
    assert app.config["PERMANENT_SESSION_LIFETIME"] == timedelta(minutes=15)
    assert app.config["SESSION_REFRESH_EACH_REQUEST"] is True

    _create_user(app, "sessuser", "sess@example.com", "StrongPassword123!")
    with client:
        _login(client, app, "sessuser", "StrongPassword123!")
        assert session.permanent is True


def test_oversized_request_rejected(client, app):
    oversized_payload = {"username": "a" * (1024 * 1024 + 100), "password": "StrongPassword123!"}
    resp = client.post(_url(app, "auth.login"), data=oversized_payload)
    assert resp.status_code == 413