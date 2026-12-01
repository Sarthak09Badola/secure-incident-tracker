# Security Requirements

## Requirements

### SR-01: Authentication
- **Statement:** Passwords must be hashed with Argon2, be at least 12 characters long (no forced symbol/uppercase rules), and not match a common password list. Failed logins must show a generic error message and lock the account for 15 minutes after 5 failed attempts.
- **Rationale:** Stops credential cracking, username enumeration, and brute-force attacks (NIST SP 800-63B, OWASP A07).
- **Test Method:** pytest checks for Argon2 hashes, common password rejection, generic error messages, and lockout after 5 failures.

### SR-02: Authorization (RBAC and IDOR)
- **Statement:** Admin routes must check the user's role on the server using a `@role_required` decorator and return 403 for non-admins. Incident routes must check that `incident.owner_id == current_user.id` unless the user is an admin.
- **Rationale:** Prevents privilege escalation and stops analysts from viewing or editing each other's incidents (OWASP A01).
- **Test Method:** pytest role checks and manual IDOR test where Analyst A tries to open or edit Analyst B's incident ID.

### SR-03: Session Management
- **Statement:** Session cookies must use `HttpOnly`, `SameSite=Lax`, and `Secure` (in production). Sessions must time out after 15 minutes of inactivity and be cleared on logout.
- **Rationale:** Reduces risk of session hijacking, cookie theft via XSS, and CSRF (OWASP A07).
- **Test Method:** Check cookie flags in browser DevTools and verify expired or logged-out sessions cannot access protected pages.

### SR-04: Input Validation and Output Encoding
- **Statement:** All database queries must use SQLAlchemy parameterized queries. All POST forms must require a CSRF token. Severity and status must be checked against a server-side whitelist. Jinja2 auto-escaping must stay on without `|safe` on user input, and responses must include CSP, X-Content-Type-Options, and X-Frame-Options headers.
- **Rationale:** Prevents SQL injection, stored XSS, CSRF, and clickjacking (OWASP A03).
- **Test Method:** Manual SQLi payloads on login/search, stored XSS payload in incident description, and checking response headers.

### SR-05: Logging and Rate Limiting
- **Statement:** Logouts, login successes/failures, incident changes, and admin actions must be saved to `audit_log` with user ID, action, target, IP, and timestamp. Passwords and tokens must never be logged. The login route must be rate-limited to 5 attempts per minute per IP.
- **Rationale:** Supports incident investigation and slows down brute-force attacks (OWASP A09).
- **Test Method:** Trigger auth, incident, and admin actions, confirm they appear in the admin audit log without secrets, and verify HTTP 429 on rapid login attempts.

## Status Tracker

| ID | Requirement | Status | % Complete |
|---|---|---|---|
| SR-01 | Authentication | Implemented & Verified | 100% |
| SR-02 | Authorization (RBAC and IDOR) | Implemented & Verified | 100% |
| SR-03 | Session Management | Implemented & Verified | 100% |
| SR-04 | Input Validation and Output Encoding | Implemented & Verified | 100% |
| SR-05 | Logging and Rate Limiting | Implemented & Verified | 100% |