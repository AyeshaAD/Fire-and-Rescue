# QA Checklist — Fire Station Management System

QA run: 2026-12-07. Method: automated sweep (`/tmp/qa_fire.py`, Flask test
client) **plus** live `curl` checks against the app running on port 5006.
Final result: **115/115 automated checks passed, 0 failed**, and every live
curl check passed. The database was re-seeded to pristine demo data after
the QA run.

## 1. Public routes
- [x] Home `/` returns 200, correct title, live stats (incident counts,
      avg response, stations, hydrants) rendered from the DB
- [x] Login page 200, correct title
- [x] Anonymous `/dashboard` and `/incidents` redirect (302) to `/login`
- [x] Unknown URL returns the custom 404 page

## 2. Auth & security
- [x] Login works for all six roles (super_admin, admin, station_chief,
      firefighter, dispatcher, inspector)
- [x] Dashboard shows the correct role label for each role
- [x] Wrong password rejected; 6th consecutive failure triggers the
      10-minute lockout message
- [x] POST without a CSRF token → 403 (login form and an authed form)
- [x] GET `/logout` → 405 (logout is POST-only)
- [x] Passwords stored hashed (werkzeug); password change verifies the
      current password first and rejects a wrong one

## 3. Role enforcement (UI + direct URL)
- [x] Firefighter: `/incidents/new`, `/stations/new`, `/audit-log`,
      `/settings` → 403; POST incident delete → 403
- [x] Dispatcher: `/settings`, `/audit-log` → 403; `/incidents/new` → 200
- [x] Inspector: `/stations/new` → 403; `/hydrants/new` → 200
- [x] Admin: `/settings` → 403 (Super Admin only); `/audit-log` → 200
- [x] Station Chief: editing a truck from another station → 403
- [x] Firefighter: PDF export (`/reports/incidents.pdf`) → 403
- [x] Firefighter dashboard shows "My station crew"; chief dashboard
      shows the hydrant-attention panel

## 4. Incident workflow (end to end, as Dispatcher)
- [x] Create incident with valid data → redirect to detail, row in DB
- [x] Create with invalid data (empty caller, bad phone, bad type) →
      error flash, no row created
- [x] Advance reported → dispatched (truck picker works, truck flips to
      `on_call`, `dispatched_at` stamped) → on_scene → contained →
      completed (each timestamp stamped; truck back to `available`)
- [x] Advancing past `completed` is blocked with a message
- [x] Edit incident updates location/type and persists
- [x] Upload PNG → accepted, attachment row stored, download returns 200
- [x] Upload `.exe` → rejected with an error message
- [x] Admin deletes incident → row gone, attachments cascade-deleted

## 5. CRUD for every entity (as Admin)
- [x] Station: create, edit (address change visible), delete (trucks,
      equipment and drills cascade-deleted — verified in DB)
- [x] Truck: create; maintenance record added and truck `next_service_due`
      updated automatically
- [x] Equipment: create (verified in DB)
- [x] Hydrant: create (verified in DB)
- [x] Drill: create (visible on list)
- [x] Personnel: create account (verified in DB); duplicate email rejected
- [x] Station detail page shows trucks, crew, recent incidents, equipment

## 6. Lists, filtering, sorting, pagination, search
- [x] Every list page loads 200 with content: incidents, stations,
      trucks, personnel, equipment, hydrants, drills, analytics, reports,
      notifications, profile
- [x] Incident filters: status, severity, type, station, keyword
- [x] Truck filter by status (`maintenance` shows Engine 4); personnel
      filter by role; equipment filter by condition; hydrant "needs
      attention" filter; drill "upcoming" filter
- [x] Sorting: `?sort=severity&dir=asc` works on incidents
- [x] Pagination: page 2 of incidents renders ("page 2 of 2")
- [x] Global search finds "Gulberg" (incidents) and "Engine" (trucks)

## 7. Analytics & reports
- [x] Analytics page renders server-side SVG bar charts from live data
      (incidents by type/status/severity/station/month, response by
      severity) plus avg/best/worst response and on-target share
- [x] PDFs download as real PDFs (`%PDF`, `application/pdf`):
      incident register, monthly report, equipment inventory,
      single-incident report — verified both in the test client and
      with live `curl`
- [x] Audit log records logins, incident create/status/delete, exports;
      admin can view/filter it; dispatcher gets 403

## 8. Notifications, profile, settings
- [x] Notifications page loads; mark-one-read and mark-all-read update
      the DB
- [x] Profile: password change works; wrong current password rejected
- [x] Settings (Super Admin): save persists (`response_target_minutes`
      10 → 12 → back to 10); validation rejects bad values

## 9. Live curl checks (port 5006, fresh server)
- [x] Home 200, title "Home — Lahore Fire & Rescue Service"
- [x] Login page 200, title "Log in — Lahore Fire & Rescue Service"
- [x] All six roles log in via curl with cookie jar + CSRF token and
      land on a dashboard headed with their role
- [x] Live 403s: firefighter `/settings` + `/audit-log`, dispatcher
      `/settings`, admin `/settings`; live 200: admin `/audit-log`
- [x] Live PDF download: 200, `application/pdf`, starts `%PDF`
- [x] Live analytics 200, incidents page 2 200

## Defects found and fixed during QA
1. **Flash-message loop had `endif`/`endfor` swapped in `base.html`** —
   every page 500'd. Fixed; all pages render.
2. **Imported Jinja macros could not see `page_url`/`sort_url`** —
   `{% from ... import ... %}` needs `with context`. Fixed in all 10
   templates that import macros.
3. **fpdf2 core fonts are latin-1 only** — the em-dash in "Monthly
   Report — 2026-12" crashed the monthly PDF. Added a `_latin1()`
   sanitiser for every PDF string.
4. **Inventory PDF `ORDER BY station, name` was ambiguous** (both joined
   tables have `name`) — fixed to qualified column names.
5. **Seed bug: maintenance insert had 7 values for 8 columns** (`next_due`
   missing) — fixed in `seed.py`.
6. **Dispatch form's truck picker was an empty `<select>`** — the detail
   route now passes available trucks and pre-selects the assigned one;
   reassigning a truck on dispatch releases the previous truck.
7. **QA script itself** had two check bugs (DB path pointed at `/tmp`;
   list-page checks didn't account for 10-per-page pagination) — fixed
   in the script, not the app.

## Not verified by automated means (stated plainly)
- **Visual responsive layout / dark-mode toggle:** verified by reading the
  CSS (breakpoints at 900px/760px, `data-theme` toggle persisted in
  `localStorage`) and by confirming pages render without overlap in the
  HTML — no rendered screenshots were taken, because no live-browser
  session was available to this builder. The coordinator should eyeball
  the login/dashboard on a phone-width viewport once deployed.
- **gunicorn on EC2:** the app runs under Flask's dev server locally and
  the README documents the gunicorn command; the EC2 run itself is the
  coordinator's step (this builder was told not to deploy).
