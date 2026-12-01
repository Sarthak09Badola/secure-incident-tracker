# SecureTrack - Secure Incident Management Web Application

## 1. Project Overview
SecureTrack is a security-hardened web application built with Python and Flask for recording, investigating, and managing operational security incidents. Engineered using a security-by-design approach aligned with the OWASP Top Ten, NIST SP 800-63B, and STRIDE threat modeling, it enforces layered defenses across authentication, access control, input handling, session management, and audit logging.

## 2. Key Features
- **Role-Based Access Control (RBAC):** Separate `Analyst` and `Admin` roles enforced via `@role_required`.
- **Incident Management (CRUD & Search):** Analysts create, view, edit, and search their own incidents; Admins manage all incidents and users.
- **Account & Lockout Management:** Admins can enable/disable accounts and unlock locked-out users (`/admin/users`).
- **Security Audit Trail:** Centralized logging of authentication failures, 403 denials, and administrative actions (`/admin/audit`).

## 3. Project Structure
```text
secure-incident-tracker/
|-- app/
|   |-- __init__.py        # App factory, security headers, config guards
|   |-- admin.py           # Admin user management & audit log routes
|   |-- audit.py           # Centralized security event logging
|   |-- auth.py            # Registration, login, logout, lockout, password blocklist
|   |-- config.py          # Environment configs, session timeout, request size limit
|   |-- decorators.py      # RBAC (@role_required) decorator
|   |-- extensions.py      # SQLAlchemy, LoginManager, CSRF, Limiter
|   |-- forms.py           # WTForms server-side validation
|   |-- incidents.py       # Incident CRUD, search, IDOR ownership checks
|   |-- models.py          # User, Incident, AuditLog ORM models
|   `-- templates/         # Auto-escaped Jinja2 HTML templates
|-- docs/                  # Requirements and architecture documentation
|-- tests/                 # Automated pytest security test suite
|-- requirements.txt       # Pinned Python dependencies
|-- run.py                 # Application entry point
|-- SECURITY.md            # Security policy and verification summary
`-- README.md
```

## 4. Setup & Installation
1. Clone the repository:
   ```bash
   git clone https://github.com/Sarthak09Badola/secure-incident-tracker.git
   cd secure-incident-tracker
   ```
2. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # macOS / Linux:
   source .venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Configure environment variables (create a `.env` file in the root directory — **required for local runs**, as the app defaults to `production` and refuses to start without a real `SECRET_KEY`):
   ```env
   SECRET_KEY=your-strong-random-secret-key
   FLASK_ENV=development
   ```
5. Run the application:
   ```bash
   python run.py
   ```

## 5. Usage
- Register a new Analyst account at `/register` and log in at `/login`.
- Create, view, edit, and search incidents from the main dashboard.
- Admin accounts can access `/admin/users` (toggle active status, unlock accounts) and `/admin/audit` (inspect the latest 100 security events).

## 6. Security Improvements Implemented
- **Authentication:** Argon2id password hashing (`argon2-cffi`), 12-character minimum length with NIST SP 800-63B common-password blocklist, 5-attempt account lockout, and login rate limiting (`Flask-Limiter`).
- **Authorization:** RBAC (`@role_required`) and object-level IDOR ownership checks (`can_access_incident`).
- **Injection & XSS Defense:** Parameterized `SQLAlchemy` ORM queries, server-side `WTForms` validation, `Jinja2` auto-escaping (no `|safe` filters), and a 1 MB `MAX_CONTENT_LENGTH` request size cap.
- **Session & Browser Hardening:** `CSRFProtect`, `HttpOnly` / `SameSite=Lax` cookies, 15-minute sliding idle session timeout, strict Content Security Policy (CSP), HSTS headers, and production `SECRET_KEY` enforcement.

## 7. Testing & Verification
- **Automated Security Tests (`pytest`):**
  ```bash
  pytest
  ```
  *Result:* 13/13 tests passing (`tests/test_security.py`).
- **Static Application Security Testing (`Bandit`):**
  ```bash
  bandit -r app/
  ```
  *Result:* 0 issues identified, 0 files skipped.

## 8. Contributions & References

### Contributions
- **Sarthak Badola:** Sole author and developer - designed the STRIDE threat model, implemented Flask application architecture, Argon2id authentication, RBAC/IDOR access controls, WTForms validation, CSP/security headers, audit logging, automated `pytest` security suite, and Bandit SAST verification.
- **Open-Source Frameworks & Libraries Credited:** Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF, WTForms, Flask-Limiter, `argon2-cffi`, `python-dotenv`, `pytest`, and Bandit.

### References
- [1] OWASP Foundation, "OWASP Top Ten 2021," 2021. [Online]. Available: https://owasp.org/Top10/
- [2] OWASP Foundation, "OWASP Cheat Sheet Series," 2024. [Online]. Available: https://cheatsheetseries.owasp.org/
- [3] NIST, "SP 800-63B: Digital Identity Guidelines - Authentication and Lifecycle Management," 2017. [Online]. Available: https://pages.nist.gov/800-63-3/sp800-63b.html
- [4] Pallets Projects, "Flask Security Considerations," 2025. [Online]. Available: https://flask.palletsprojects.com/en/stable/web-security/
- [5] PyCQA, "Bandit: Security Linter for Python," 2025. [Online]. Available: https://bandit.readthedocs.io/