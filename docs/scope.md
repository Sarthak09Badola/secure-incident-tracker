# Scope and Data Model

## Purpose
A simple internal web app for tracking security incidents. Analysts log and manage their own incidents, and admins manage user accounts and review the audit log.

## Roles
- **Analyst**: Can log in, create incidents, and view, edit, or close only their own incidents. Cannot see other analysts' incidents or open admin pages.
- **Admin**: Can do everything an analyst can across all incidents, plus create/disable users, change roles, and view the audit log.

## Tables

### users
- `id`: integer, primary key
- `username`: string(64), unique, not null
- `email`: string(120), unique, not null
- `password_hash`: string(255), not null (Argon2)
- `role`: string(20), not null (`analyst` or `admin`)
- `is_active`: boolean, default true
- `failed_attempts`: integer, default 0
- `locked_until`: datetime, nullable
- `created_at`: datetime, not null

### incidents
- `id`: integer, primary key
- `title`: string(150), not null
- `description`: text, not null
- `severity`: string(20), not null (`low`, `medium`, `high`, `critical`)
- `status`: string(20), not null (`open`, `in_progress`, `closed`)
- `owner_id`: integer, foreign key to `users.id`
- `created_at`: datetime, not null
- `updated_at`: datetime, not null

### audit_log
- `id`: integer, primary key
- `user_id`: integer, foreign key to `users.id`, nullable
- `action`: string(64), not null
- `target`: string(128), nullable
- `ip`: string(45), not null
- `timestamp`: datetime, not null
