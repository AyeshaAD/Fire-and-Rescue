# Audit — Campus Events Hub (the app this Fire Station system replaces the pattern of)

Audited: 2026-12-07. Source: `~/workspace/projects/campus-events/` — `app.py`
(385 lines), `schema.sql`, `seed.py`, `templates/`, `static/style.css`.
Stack: Flask + SQLite (plain `sqlite3`) + Jinja + vanilla CSS. Port 5006 on EC2.

## What it does well (kept as the house pattern)

- **Passwords are hashed** with `werkzeug.security.generate_password_hash` /
  `check_password_hash` — no plaintext passwords anywhere.
- **SQL injection is prevented** — every query uses `?` parameter placeholders;
  no string-concatenated SQL.
- **XSS is prevented by default** — Jinja auto-escaping is on; no `|safe` used.
- **Admin routes are enforced on the backend** — `admin_required` decorator
  aborts 403 server-side, not just by hiding buttons in templates.
- `PRAGMA foreign_keys = ON` is set per connection; `UNIQUE (event_id, user_id)`
  enforces one RSVP per student at the database level.

## Weaknesses found (each one is fixed in the Fire Station build)

| # | Weakness | Evidence | Severity |
|---|----------|----------|----------|
| 1 | **No CSRF protection at all** | No CSRF token anywhere. Every POST form (`/rsvp`, `/admin/approve`, `/admin/delete`, `/create`, `/register`, `/login`) accepts a bare form post. A malicious page could RSVP, approve or **delete an event** while an admin is logged in. | High |
| 2 | **Logout is a GET request** | `@app.route("/logout")` with no method restriction — a single `<img src=".../logout">` on any page logs the admin out. | Medium |
| 3 | **Hardcoded secret key** | `app.config["SECRET_KEY"] = "campus-events-secret-key"` in source. Anyone with the repo can forge session cookies and become admin. | High |
| 4 | **Debug mode on in the run block** | `app.run(..., debug=True)` — the Werkzeug debugger is exposed on a public EC2 port; a debugger PIN leak gives remote code execution. | High |
| 5 | **No audit logging** | No record of who approved, featured or deleted an event, or when. A deleted event leaves no trace of who did it. | Medium |
| 6 | **No role model** | One boolean `is_admin`. No way to distinguish an organiser, a moderator and a full admin; every privileged action is all-or-nothing. | Medium |
| 7 | **Foreign keys have no `ON DELETE` action** | `rsvps.event_id REFERENCES events(id)` with no cascade — `admin_delete_event` must hand-delete RSVPs first; any missed path leaves orphans. | Low |
| 8 | **No input validation beyond emptiness** | No length limits on title/description/society; no email format check on register; capacity only checked with `.isdigit()` (accepts `999999999`). No phone/format validation anywhere. | Medium |
| 9 | **No session hardening** | No `PERMANENT_SESSION_LIFETIME`, no `SESSION_COOKIE_SECURE` / `SAMESITE` settings; sessions never expire server-side. | Low |
| 10 | **No rate limiting / brute-force protection** | `/login` can be hammered with unlimited password guesses; no lockout, no delay. | Medium |
| 11 | **No file-upload handling at all** | Not a weakness in itself, but the pattern has no safe-upload example (whitelist, size limit, `secure_filename`) for the new app to copy. | — |
| 12 | **No global search, pagination or sorting** | Browse filters exist but results are unpaginated and unsortable; no search across entities. | Low (UX) |

## Verdict

The house pattern (Flask + SQLite + Jinja + vanilla CSS, one `app.py`,
`schema.sql`, `seed.py`, `templates/`, `static/style.css`) is sound and is
reused for the Fire Station system. The security gaps above are all closed
in the new build: per-session CSRF tokens on every POST, POST-only logout,
secret key from environment with a dev fallback, `debug=False` by default,
full audit-log table + viewer, six enforced backend roles, `ON DELETE`
actions on every foreign key, validated/sanitised inputs with length limits,
session lifetime + `SameSite=Lax` cookies, and login-attempt throttling.
