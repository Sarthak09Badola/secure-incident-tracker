# SecureTrack — Secure Incident Management System

A security-hardened Flask web application for tracking and managing security incidents, built with defense-in-depth controls aligned to **OWASP Top 10** and **NIST SP 800-63B**.

## Security Controls

| Domain | Implementation |
| --- | --- |
| **Password Storage** | Argon2id hashing (`argon2-cffi`) with per-password random salts |
| **Password Policy** | NIST SP 800-63B minimum 12-character requirement |
| **Brute-Force Protection** | Account lockout after repeated failed logins + per-route rate limiting (`Flask-Limiter`) |
| **Access Control (RBAC & IDOR)** | Server-side `@role_required` decorator and `can_access_incident()` ownership checks |
| **CSRF Protection** | Synchronizer token validation on all state-changing `POST` forms (`Flask-WTF`) |
| **XSS Prevention** | Jinja2 auto-escaping (no `|safe`) + strict `Content-Security-Policy` (`script-src 'self'`) |
| **SQL Injection Prevention** | Parameterized SQLAlchemy ORM queries throughout |
| **Security Headers** | `CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HSTS` (prod) |
| **Audit Logging** | Immutable database audit trail for logins, access denials, incident changes, and admin actions |
| **Error Handling** | Custom `403`, `404`, `429`, and `500` templates to prevent stack-trace disclosure |

## STRIDE Threat Model Summary

- **Spoofing:** Mitigated via Argon2id authentication, generic login errors, rate limiting, and account lockout.
- **Tampering:** Mitigated via CSRF tokens, `POST`-only state changes, and parameterized ORM queries.
- **Repudiation:** Mitigated via `AuditLog` entries capturing UTC timestamp, user ID, action, target, and client IP.
- **Information Disclosure:** Mitigated via server-side ownership checks (preventing IDOR), custom error pages, and `HttpOnly` session cookies.
- **Denial of Service:** Mitigated via `Flask-Limiter` rate limits on authentication endpoints.
- **Elevation of Privilege:** Mitigated via server-side `@role_required("admin")` enforcement on `/admin/*` and incident deletion routes.

## Quick Start

~~~bash
# 1. Clone and enter the repository
git clone https://github.com/Sarthak09Badola/secure-incident-tracker.git
cd secure-incident-tracker

# 2. Create and activate a virtual environment
python -m venv .venv
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Seed the initial admin account (min 12-char password)
python seed_admin.py

# 5. Run the application
python run.py
~~~

Open `http://127.0.0.1:5000` in your browser.

## Running Automated Security Tests

~~~bash
python -m pytest
~~~

The test suite (`tests/test_security.py`) verifies security headers, custom error pages, password policy enforcement, IDOR blocking between analysts, admin RBAC enforcement, and stored XSS escaping.

## Project Structure

~~~text
secure-incident-tracker/
├── app/
│   ├── __init__.py        # App factory, security headers, error handlers
│   ├── admin.py           # Admin user management & audit log viewer
│   ├── audit.py           # Security event logging helper
│   ├── auth.py            # Registration, Argon2 login, lockout, rate limits
│   ├── config.py          # Environment-based configuration
│   ├── decorators.py      # RBAC & ownership check helpers
│   ├── extensions.py      # SQLAlchemy, LoginManager, CSRF, Limiter
│   ├── incidents.py       # Incident CRUD & ORM search
│   ├── models.py          # User, Incident, AuditLog models
│   └── templates/         # Jinja2 templates & custom error pages
├── tests/
│   └── test_security.py   # Automated pytest security suite
├── seed_admin.py          # CLI script to create the initial admin user
├── run.py                 # Application entry point
└── requirements.txt       # Pinned Python dependencies
~~~
