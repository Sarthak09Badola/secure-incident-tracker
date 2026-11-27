import getpass
from argon2 import PasswordHasher
from app import create_app
from app.extensions import db
from app.models import User

app = create_app()
ph = PasswordHasher()

with app.app_context():
    existing = User.query.filter_by(username="admin").first()
    if existing:
        print("Admin user already exists.")
    else:
        password = getpass.getpass("Enter admin password (min 12 chars): ")
        if len(password) < 12:
            raise SystemExit("Password must be at least 12 characters.")
        admin = User(
            username="admin",
            email="admin@securetrack.local",
            password_hash=ph.hash(password),
            role="admin",
            is_active=True,
        )
        db.session.add(admin)
        db.session.commit()
        print("Admin user created successfully.")
