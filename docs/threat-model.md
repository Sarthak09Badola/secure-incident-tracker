# Threat Model

## 1. Level 0 DFD
See `docs/dfd-level0.drawio`.
- **External Entities:** Analyst, Admin
- **Process:** 1.0 Incident Tracker (Flask App)
- **Data Store:** D1 SQLite Database (`users`, `incidents`, `audit_log`)
- **Trust Boundaries:** Browser (Untrusted) -> Flask App Server -> SQLite Data Store

## 2. STRIDE Analysis

| Element | Threat (STRIDE) | Risk | Mitigation |
|---|---|---|---|
| **Analyst / Admin (Browser)** | **S**poofing | Attacker logs in with guessed or stolen credentials | Argon2 password hashing, NIST 800-63B length rules, lockout after 5 failures, login rate limit |
| **HTTP Traffic (Browser -> Flask)** | **T**ampering | Attacker modifies form fields or forges POST requests (CSRF) | Flask-WTF CSRF tokens on all POST forms, server-side input validation and whitelists |
| **Flask App (1.0)** | **R**epudiation | User denies creating, editing, or closing an incident or changing a role | Write auth, incident, and admin actions to `audit_log` with user ID, IP, and timestamp |
| **Flask App (1.0)** | **I**nformation Disclosure | Analyst reads another analyst's incident (IDOR) or sees stack traces | Server-side ownership check (`owner_id == current_user.id`), custom error pages, `DEBUG=False` |
| **Flask App (1.0)** | **D**enial of Service | Brute-force flooding of `/login` | Flask-Limiter rate limit on `/login` and account lockout |
| **Flask App (1.0)** | **E**levation of Privilege | Analyst accesses `/admin` routes to promote themselves | Server-side `@role_required('admin')` decorator on every admin route |
| **SQLite DB (D1)** | **T**ampering / **I**nfo Disclosure | SQL injection via login or search inputs | SQLAlchemy ORM parameterized queries only; never build SQL with string concatenation |

## 3. Abuse Cases

### Abuse Case 1: IDOR on Incidents
- **Actor:** Malicious Analyst (Analyst A, logged in)
- **Goal:** Read or modify an incident owned by Analyst B.
- **Attack Flow:** Analyst A opens their own incident at `/incidents/1`, notices the sequential ID in the URL, and manually changes it to `/incidents/2` or submits an edit POST to `/incidents/2/edit`.
- **Impact:** Unauthorized disclosure or tampering of confidential security incident details.
- **Defence:** Every incident read, edit, and close route checks `incident.owner_id == current_user.id or current_user.role == "admin"` on the server, returning HTTP 403 if the check fails.

### Abuse Case 2: Stored XSS in Incident Description
- **Actor:** Malicious Analyst or compromised account
- **Goal:** Run JavaScript in an Admin's browser when the Admin views an incident.
- **Attack Flow:** The attacker creates an incident with `<script>alert('xss')</script>` in the description field. When an Admin opens that incident, the browser would execute the script if rendered unescaped.
- **Impact:** Session hijacking or unauthorized admin actions performed in the Admin's browser.
- **Defence:** Jinja2 auto-escaping stays enabled on all templates (never use `|safe` on user input), `HttpOnly` blocks JS from reading session cookies, and a strict `Content-Security-Policy` header blocks inline scripts.
