# Fire Station Management System

A production-style web app for a city fire & rescue department: **emergency
incident reports, dispatch workflow, stations, trucks & maintenance,
firefighters & rosters, equipment, hydrants, drills & training, response-time
analytics and PDF reports** — all database-backed, every button working.

**Built for:** Ayesha Fatima (SAP 70187440), University of Lahore.
**Replaces:** Campus Events Hub on port **5006**.
**Stack:** Python Flask + SQLite (plain `sqlite3`, no ORM) + Jinja templates +
vanilla CSS + fpdf2 for PDF reports. No frontend framework, no external APIs.

## Project structure

```
fire-station/
├── app.py               # the whole web app: auth, roles, incidents, fleet,
│                        #   personnel, equipment, hydrants, drills, analytics,
│                        #   reports (PDF), search, notifications, audit log
├── schema.sql           # database tables (users, stations, trucks, maintenance,
│                        #   incidents, equipment, hydrants, drills, attachments,
│                        #   notifications, audit_log, settings)
├── seed.py              # demo data: 6 roles, 3 stations, 6 trucks, 12 incidents…
├── fire_station.db      # created by seed.py (SQLite file)
├── AUDIT.md             # security audit of the Campus Events Hub this replaces
├── QA-CHECKLIST.md      # the full QA run: 115 checks, all passing
├── venv/                # project virtual environment (Flask + fpdf2)
├── uploads/             # incident attachments (PNG/JPG/PDF, max 5 MB)
├── static/
│   └── style.css        # all styling — flame red / charcoal / amber,
│                        #   light + dark mode, responsive sidebar layout
└── templates/           # base, landing, login, dashboard, incidents,
                         #   stations, trucks, personnel, equipment, hydrants,
                         #   drills, analytics, reports, search, notifications,
                         #   audit_log, profile, settings, error
```

## How it works

- **Auth & roles (enforced on the backend, not just by hiding buttons):**
  Super Admin, Admin, Station Chief, Firefighter, Dispatcher, Inspector.
  Every route checks the role with a decorator; station chiefs are
  additionally scoped to their own station. Passwords are hashed with
  `werkzeug.security`; every POST carries a CSRF token; logins lock out for
  10 minutes after 5 failed attempts; sessions last 8 hours.
- **Incidents:** report a call (caller, phone, location, type, severity),
  then advance it through the dispatch workflow —
  **reported → dispatched → on scene → contained → completed** — with a
  timestamp recorded at every step and the truck's status updated
  automatically (available → on call → available). Attach photos/PDFs.
- **Stations & coverage:** each station has an address, coverage area, phone
  and chief; the station page shows its trucks, crew, recent incidents,
  equipment and hydrants.
- **Trucks & maintenance:** call sign, type, status, mileage, last/next
  service; every service visit is logged (type, cost, next due) and updates
  the truck's service dates.
- **Personnel:** full roster with rank, shift, station and status; admins
  create/edit/deactivate accounts and reset passwords.
- **Equipment & inventory:** item, category, quantity, condition, station.
- **Hydrants:** code, location, status, inspection dates; "needs attention"
  filter shows faulty or overdue hydrants.
- **Drills & training:** type, date, station, participants, outcome
  (Pass / Needs Improvement / Fail).
- **Analytics:** average dispatch and response times overall, by severity and
  by station; share of arrivals inside the response target; incidents by
  type, status, severity, station and month — all as server-rendered SVG
  charts computed live from the database.
- **Reports:** one-click PDFs (incident register, monthly report, equipment
  inventory, single-incident report with dispatch timeline).
- **Search:** one box searches incidents, stations, trucks, people,
  equipment and hydrants.
- **Notifications:** new incidents and status changes notify dispatchers,
  chiefs and admins; personal notification centre with mark-read.
- **Audit log:** every login, create, update, delete, status change and
  export is logged with user, IP and time; viewable/filterable by admins.
- **Profile & settings:** change your own name/phone/password; the Super
  Admin configures department name, emergency number, response target and
  rows per page.
- **Design:** custom CSS, Inter/Sora typography, sidebar navigation,
  dark/light toggle (persisted), responsive down to mobile, empty states,
  confirm-delete modals, loading-free server-rendered pages.

## Run locally

```bash
cd fire-station
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install flask fpdf2
python3 seed.py                   # creates fire_station.db + demo data
python3 app.py
```

Open **http://localhost:5006**

Demo accounts: `seed.py` creates one account per role — Super Admin, Admin,
Station Chief (Ayesha Fatima), Firefighter, Dispatcher, Inspector.
Credentials are not published here.

Seeded demo data: 12 users (6 roles), 3 stations, 6 trucks, 8 maintenance
records, 12 incidents across all five dispatch statuses (5 completed with
real response times, 1 contained, 1 on scene, 2 dispatched, 3 reported),
12 equipment items, 10 hydrants (3 faulty), 8 drills (5 past, 3 upcoming),
5 notifications. To start fresh, delete `fire_station.db` and run
`python3 seed.py` again.

## Deploy on AWS EC2 (Ubuntu)

Same class server as the other apps — this one takes **port 5006**.

1. **Security group:** add an inbound rule — **Custom TCP, port 5006,
   source 0.0.0.0/0**.
2. **Connect:** `ssh -i your-key.pem ubuntu@<public-ip>` (or via the
   egress-proxy tunnel used for the other apps).
3. **Install and run on the server:**
   ```bash
   sudo apt update && sudo apt install -y python3 python3-venv python3-pip
   # copy this project folder to the server (scp, or git clone)
   cd fire-station
   python3 -m venv venv
   source venv/bin/activate
   pip install flask fpdf2 gunicorn
   python3 seed.py
   export FIRE_STATION_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
   gunicorn -b 0.0.0.0:5006 app:app
   ```
   (Running plain `PORT=5006 python3 app.py` works too — gunicorn is just
   the more robust way to serve it.)
4. **Share the link:** open `http://<public-ip>:5006` in a browser.

Notes: the app listens on `0.0.0.0` so EC2 can serve it; `SECRET_KEY` comes
from the `FIRE_STATION_SECRET_KEY` environment variable (a development
fallback is used only when it is unset — the app prints a warning);
`debug` is off; the SQLite file lives next to the code, so back it up if
the data matters. A systemd service with `Restart=always` (as used for the
other class apps) is the recommended way to keep it running.

## 2-minute class demo script

> "This is the Fire Station Management System. When someone calls 1122, the
> dispatcher logs the call here — and the whole department works from the
> same live picture until the incident is closed."
>
> 1. **Landing + login (15s):** "The home page shows live totals and the
>    latest incidents. I log in as the dispatcher."
> 2. **Report an incident (25s):** "A caller reports a shop fire on
>    Ferozepur Road. I log it — caller, phone, location, severity — and it
>    appears as Reported. The chief and dispatcher get a notification."
> 3. **Dispatch workflow (30s):** "I dispatch Engine 1 — the truck flips to
>    On Call and the dispatch time is stamped. Then On Scene, Contained,
>    Completed — every step is timestamped, so the response time is real
>    data, not a guess."
> 4. **Analytics (20s):** "The analytics page shows average response time
>    by severity and by station, and how many arrivals beat the 10-minute
>    target — all computed from those timestamps."
> 5. **Roles + reports (30s):** "Log in as a firefighter and the admin
>    pages are gone — try the URL directly and you get a 403, because the
>    check is on the server. And every report — the incident register, the
>    monthly report — downloads as a real PDF. Frontend, backend and
>    database, deployed on AWS EC2 — that is the whole project."

## Run with Docker

```bash
cd fire-station
# Build the offline wheelhouse first (the Dockerfile installs from it):
python3 -m pip wheel --no-cache-dir -w vendor -r requirements.txt
docker build -t fire-station:latest .
docker run -d --name fire-station -p 5006:5006 fire-station:latest
```

**Seed the database (required, manual step):** the image does not contain
`fire_station.db` (the live database file is committed to the repository as a
record, but the container starts empty) and the app only
auto-creates its tables when run as `python3 app.py` — under gunicorn
`init_db()` is never called. So after the container starts, create and seed
the database inside it:

```bash
docker exec fire-station python seed.py
```

`seed.py` deletes any existing `fire_station.db` and recreates it from
`schema.sql` with the demo data (one demo account per role, plus the seeded
stations, trucks and incidents). Re-running it wipes the data, so run it once per fresh
container. Until it has been run, pages that touch the database — including
`GET /` — fail with a database error, because the tables do not exist yet.

Then open **http://localhost:5006**. To keep the data across container
restarts, mount a volume for the database file:

```bash
docker run -d --name fire-station -p 5006:5006 \
  -v fire-station-data:/app fire-station:latest
```

Set a real secret key in production (otherwise the app runs on its
development fallback key and prints a warning):

```bash
docker run -d --name fire-station -p 5006:5006 \
  -e FIRE_STATION_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')" \
  fire-station:latest
```

**docker-compose note:** no `docker-compose.yml` is included in this repo
yet. The equivalent compose service is a one-service setup — image built
from this directory, port `5006:5006`, a named volume for `/app` (so the
seeded `fire_station.db` survives restarts), and `FIRE_STATION_SECRET_KEY`
in `environment:` — followed by the same one-off `docker compose exec
fire-station python seed.py` step above.

## CI (Jenkins)

`Jenkinsfile` is a declarative pipeline (`agent any`) that runs on every
build:

1. **Checkout** — clones this repo from
   `file:///home/hatch/workspace/projects/fire-station`, branch `main`.
2. **Test** — there is no `qa_test.py` in this repo (the full QA run lives
   in `QA-CHECKLIST.md` as a manual checklist), so this stage is a
   syntax/import check: `python3 -m py_compile app.py` plus
   `python3 -c "import app"`. Output goes to `test.log`. Note: the import
   check needs Flask and fpdf2 installed on the Jenkins agent (for example
   `pip install -r requirements.txt`) — it is not self-contained.
3. **Docker Build** — `docker build -t fire-station:latest .`
4. **Smoke Test** — starts the image detached on port 5006, runs the
   documented manual seed step inside the container
   (`docker exec fire-station-test python seed.py` — required because
   gunicorn never runs `init_db()`), retries `curl` for up to 30 seconds,
   then requires `curl -f http://localhost:5006/` to return HTTP 200.
5. **Archive** — archives `test.log` as a build artifact.

The `post { always }` block stops and removes the `fire-station-test`
container so no test container is left running after the build.
