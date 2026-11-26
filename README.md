# Secure Incident Tracker

## Overview
Analysts can create, view, edit and close their own incidents. A Flask and SQLite web app for monitoring security incidents, so users can be managed by admins and view the audit log.

## Features and Security Objectives
- Authentication - Argon2 password hashing, NIST 800-63B password rules, generic login errors, and account lockout, broadly speaking.
- Authorization - Server-side function checks and ownership checks to prevent IDOR.
- Sessions, namely HttpOnly, SameSite=Lax, and Secure (prod) cookies, idle timeout, and logout invalidation.
- How about this and input, such as Parameterized SQLAlchemy queries, CSRF protection, Jinja2 auto-escaping, and security headers, in real-world scenarios.
- And logging and Rate Limiting - Audit log for auth, incident and admin events, plus rate limiting on login, in many respects.

## Project Structure
- app/: Flask app factory, config, models, routes, and templates
- docs/: Scope, security requirements, and threat model
- tests/: Automated pytest tests

## Setup
(To be added)

## Usage
(To be added)

## Security Improvements
(To be added after testing)

## Testing
(To be added)

## References
- NIST SP 800-63B Digital Identity Guidelines
- OWASP Top 10 (2021)
