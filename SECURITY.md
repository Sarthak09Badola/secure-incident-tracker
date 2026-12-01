# Security Policy - SecureTrack

## Implemented Security Controls
- **Authentication:** Argon2id password hashing (`argon2-cffi`), 5-attempt account lockout, and rate limiting (`Flask-Limiter`).
- **Authorization:** Role-Based Access Control (`@role_required`) and IDOR ownership verification (`can_access_incident`).
- **Input & Injection Defense:** Server-side `WTForms` validation, `SQLAlchemy` parameterized ORM queries, and `Jinja2` auto-escaping.
- **Session & Browser Hardening:** `HttpOnly` / `SameSite` cookies, `CSRFProtect`, strict Content Security Policy (CSP), and HSTS headers.
- **Configuration & Logging:** Production `SECRET_KEY` enforcement and centralized security audit logging.

## Verification
- **Automated Security Tests:** 10/10 passing via `pytest` (`tests/test_security.py`).
- **Static Analysis (SAST):** Bandit 1.9.4 scan across `app/` (454 LOC, 0 issues, 0 files skipped).

## Known Limitations & Future Hardening
- In-memory rate limiting should be backed by Redis in multi-worker production deployments.
- Sequential integer incident IDs can be migrated to UUIDv4 for defense-in-depth alongside existing IDOR checks.