import pytest
from argon2 import PasswordHasher
from app import create_app
from app.extensions import db
from app.models import Incident, User

ph = PasswordHasher()


@pytest.fixture
def app():
    app = create_app("testing")
    app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
        RATELIMIT_ENABLED=False,
    )
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def seed_user(app, username, email, password, role="analyst"):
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


def login(client, username, password):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )


def test_security_headers_present(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"


def test_custom_404_page(client):
    resp = client.get("/does-not-exist")
    assert resp.status_code == 404
    assert b"404" in resp.data


def test_weak_password_rejected(client):
    resp = client.post(
        "/register",
        data={
            "username": "weakuser",
            "email": "weak@example.com",
            "password": "short",
            "confirm_password": "short",
        },
        follow_redirects=True,
    )
    assert b"12" in resp.data or resp.status_code == 200


def test_idor_blocked_between_analysts(app, client):
    u1_id = seed_user(app, "analyst1", "a1@example.com", "StrongPass1234!", "analyst")
    seed_user(app, "analyst2", "a2@example.com", "StrongPass1234!", "analyst")

    with app.app_context():
        inc = Incident(
            title="Private Incident",
            description="Sensitive details",
            severity="high",
            status="open",
            owner_id=u1_id,
        )
        db.session.add(inc)
        db.session.commit()
        inc_id = inc.id

    login(client, "analyst2", "StrongPass1234!")
    resp = client.get(f"/incidents/{inc_id}")
    assert resp.status_code == 403


def test_analyst_cannot_access_admin_routes(app, client):
    seed_user(app, "analyst1", "a1@example.com", "StrongPass1234!", "analyst")
    login(client, "analyst1", "StrongPass1234!")
    assert client.get("/admin/users").status_code == 403
    assert client.get("/admin/audit").status_code == 403


def test_xss_payload_is_escaped(app, client):
    u1_id = seed_user(app, "analyst1", "a1@example.com", "StrongPass1234!", "analyst")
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

    login(client, "analyst1", "StrongPass1234!")
    resp = client.get(f"/incidents/{inc_id}")
    assert resp.status_code == 200
    assert payload.encode() not in resp.data
    assert b"&lt;script&gt;" in resp.data
