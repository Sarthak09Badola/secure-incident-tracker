# Secure Incident Tracker

## Overview
A Flask and SQLite web app for tracking security incidents. Analysts can create, view, edit, and close their own incidents. Admins can manage users and view the audit log.

## Features and Security Objectives
- Authentication: Argon2 password hashing, NIST 800-63B password rules, generic login errors, and account lockout.
- Authorization: Server-side role checks and ownership checks to prevent IDOR.
- Sessions: HttpOnly, SameSite=Lax, and Secure (prod) cookies, idle timeout, and logout invalidation.
- Input and Output: Parameterized SQLAlchemy queries, CSRF protection, Jinja2 auto-escaping, and security headers.
- Logging and Rate Limiting: Audit log for auth, incident, and admin events, plus rate limiting on login.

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
