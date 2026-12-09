"""
Fire Station Management System — replaces the Campus Events Hub on port 5006.

Stack: Python Flask + SQLite (plain sqlite3, no ORM) + Jinja + vanilla CSS.
Run:  python3 seed.py && python3 app.py   then open http://localhost:5006

Built for: Ayesha Fatima (SAP 70187440), University of Lahore.

Security (fixes every weakness found in the Campus Events Hub audit):
- CSRF token on every POST form, validated server-side before dispatch.
- Secret key from the FIRE_STATION_SECRET_KEY environment variable.
- debug=False by default; login throttling (5 failures -> 10 minute lockout).
- Six roles enforced by backend decorators on every route, never only by
  hiding buttons; station chiefs are additionally scoped to their own station.
- Foreign keys with ON DELETE actions, PRAGMA foreign_keys = ON.
- Full audit log (who did what, when, from which IP) + viewer.
- Validated, length-limited inputs; parameterised queries only; Jinja
  auto-escaping; secure file uploads (extension whitelist, 5 MB cap,
  uuid file names via werkzeug secure_filename).
- Sessions: 8-hour lifetime, HttpOnly, SameSite=Lax.
"""
import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta
from functools import wraps
from io import BytesIO

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, send_file, send_from_directory, session, url_for)
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "fire_station.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "pdf"}
MAX_UPLOAD_MB = 5

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get(
    "FIRE_STATION_SECRET_KEY", "fire-station-dev-key-change-me")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024
app.config["UPLOAD_FOLDER"] = UPLOAD_DIR
os.makedirs(UPLOAD_DIR, exist_ok=True)

ROLES = ["super_admin", "admin", "station_chief", "firefighter",
         "dispatcher", "inspector"]
ROLE_LABELS = {
    "super_admin": "Super Admin", "admin": "Admin",
    "station_chief": "Station Chief", "firefighter": "Firefighter",
    "dispatcher": "Dispatcher", "inspector": "Inspector",
}
INCIDENT_TYPES = ["Fire", "Rescue", "Accident", "Hazmat", "Medical", "Other"]
SEVERITIES = ["Low", "Medium", "High", "Critical"]
INCIDENT_STATUSES = ["reported", "dispatched", "on_scene", "contained", "completed"]
STATUS_LABELS = {"reported": "Reported", "dispatched": "Dispatched",
                 "on_scene": "On Scene", "contained": "Contained",
                 "completed": "Completed"}
STATUS_NEXT = {"reported": "dispatched", "dispatched": "on_scene",
               "on_scene": "contained", "contained": "completed"}
STATUS_TS = {"dispatched": "dispatched_at", "on_scene": "on_scene_at",
             "contained": "contained_at", "completed": "completed_at"}
VEHICLE_TYPES = ["Engine", "Ladder", "Rescue", "Tanker", "Ambulance", "Command"]
TRUCK_STATUSES = ["available", "on_call", "maintenance", "out_of_service"]
RANKS = ["Chief", "Captain", "Lieutenant", "Engineer", "Firefighter",
         "Probationary Firefighter", "Inspector"]
SHIFTS = ["A", "B", "C", "Day"]
EQUIPMENT_CATEGORIES = ["Hose", "Breathing Apparatus", "Ladder", "Rescue Tool",
                        "Protective Gear", "Medical", "Communications", "Other"]
CONDITIONS = ["New", "Good", "Fair", "Needs Repair", "Out of Service"]
HYDRANT_STATUSES = ["Operational", "Low Pressure", "Damaged", "Out of Service"]
DRILL_TYPES = ["Fire Drill", "Rescue Drill", "Hazmat Drill", "First Aid",
               "Ladder Training", "Pump Training", "Evacuation Drill", "Other"]
SERVICE_TYPES = ["Routine service", "Repair", "Inspection", "Tyres",
                 "Pump test", "Other"]

# Permissions: which roles may do what (enforced on the backend).
CAN_CREATE_INCIDENT = {"dispatcher", "admin", "super_admin", "station_chief"}
CAN_DISPATCH = {"dispatcher", "admin", "super_admin", "station_chief"}
CAN_EDIT_INCIDENT = {"dispatcher", "admin", "super_admin", "station_chief"}
CAN_DELETE_INCIDENT = {"admin", "super_admin"}
CAN_MANAGE_STATIONS = {"admin", "super_admin"}
CAN_MANAGE_TRUCKS = {"admin", "super_admin", "station_chief"}
CAN_MANAGE_MAINTENANCE = {"admin", "super_admin", "station_chief", "inspector"}
CAN_MANAGE_PERSONNEL = {"admin", "super_admin"}
CAN_MANAGE_EQUIPMENT = {"admin", "super_admin", "station_chief"}
CAN_MANAGE_HYDRANTS = {"admin", "super_admin", "inspector"}
CAN_INSPECT_HYDRANT = {"admin", "super_admin", "inspector", "station_chief"}
CAN_MANAGE_DRILLS = {"admin", "super_admin", "station_chief"}
CAN_VIEW_AUDIT = {"admin", "super_admin"}
CAN_MANAGE_SETTINGS = {"super_admin"}
CAN_MANAGE_USERS = {"admin", "super_admin"}
CAN_EXPORT_REPORTS = {"admin", "super_admin", "station_chief", "inspector",
                      "dispatcher"}

# Login throttling: (email, ip) -> list of failure datetimes.
LOGIN_FAILURES = {}
MAX_LOGIN_FAILURES = 5
LOCKOUT_MINUTES = 10


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    if not os.path.exists(DATABASE):
        db = sqlite3.connect(DATABASE)
        with open(os.path.join(BASE_DIR, "schema.sql")) as f:
            db.executescript(f.read())
        db.commit()
        db.close()


def get_setting(key, default=""):
    db = get_db()
    row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


# ---------------------------------------------------------------- security
def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


@app.before_request
def validate_csrf():
    """Reject any POST whose CSRF token does not match the session token."""
    if request.method == "POST":
        token = request.form.get("csrf_token", "")
        if not token or token != session.get("csrf_token"):
            abort(403, description="Invalid or missing CSRF token.")


def current_user():
    if "user_id" not in session:
        return None
    db = get_db()
    return db.execute("SELECT * FROM users WHERE id = ?",
                      (session["user_id"],)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    """Backend role enforcement — aborts 403 unless the user has a listed role."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if user is None:
                flash("Please log in first.", "error")
                return redirect(url_for("login"))
            if user["role"] not in roles:
                abort(403, description="Your role does not allow this action.")
            return view(*args, **kwargs)
        return wrapped
    return decorator


def can_manage_station(user, station_id):
    """Admins manage every station; a station chief only manages their own."""
    if user["role"] in ("admin", "super_admin"):
        return True
    if user["role"] == "station_chief" and station_id is not None:
        return user["station_id"] == station_id
    return False


def _page_url(page):
    args = dict(request.args)
    args["page"] = page
    return url_for(request.endpoint, **{**(request.view_args or {}), **args})


def _sort_url(key):
    args = dict(request.args)
    current_dir = args.get("dir", "desc")
    if args.get("sort") == key:
        args["dir"] = "asc" if current_dir == "desc" else "desc"
    else:
        args["sort"] = key
        args["dir"] = "asc" if key in ("call_sign", "name") else "desc"
    args.pop("page", None)
    return url_for(request.endpoint, **{**(request.view_args or {}), **args})


@app.context_processor
def inject_globals():
    user = current_user()
    unread = 0
    if user:
        db = get_db()
        row = db.execute(
            "SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND is_read = 0",
            (user["id"],)).fetchone()
        unread = row["n"]
    return {
        "user": user,
        "role_labels": ROLE_LABELS,
        "csrf_field": lambda: Markup(
            f'<input type="hidden" name="csrf_token" value="{csrf_token()}">'),
        "unread_notifications": unread,
        "department_name": get_setting("department_name", "Fire & Rescue Service"),
        "emergency_number": get_setting("emergency_number", "1122"),
        "now": datetime.now(),
        "page_url": _page_url,
        "sort_url": _sort_url,
    }


@app.errorhandler(403)
def forbidden(error):
    return render_template("error.html", code=403,
                           message=getattr(error, "description",
                                           "You do not have permission to do that.")), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404,
                           message="The page you asked for does not exist."), 404


@app.errorhandler(413)
def too_large(error):
    flash(f"File too large — the limit is {MAX_UPLOAD_MB} MB.", "error")
    return redirect(request.referrer or url_for("dashboard")), 413


# ---------------------------------------------------------------- helpers
def audit(action, entity_type=None, entity_id=None, details=""):
    """Write one row to the audit log for the current user."""
    user = current_user()
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (user_id, user_name, action, entity_type, entity_id,"
        " details, ip_address) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (user["id"] if user else None, user["name"] if user else "anonymous",
         action, entity_type, entity_id, details,
         request.remote_addr or ""),
    )
    db.commit()


def notify(user_ids, title, message, link=None):
    db = get_db()
    for uid in user_ids:
        db.execute("INSERT INTO notifications (user_id, title, message, link)"
                   " VALUES (?, ?, ?, ?)", (uid, title, message, link))
    db.commit()


def notify_roles(roles, title, message, link=None):
    db = get_db()
    rows = db.execute(
        "SELECT id FROM users WHERE role IN (%s) AND status = 'active'"
        % ",".join("?" * len(roles)), list(roles)).fetchall()
    notify([r["id"] for r in rows], title, message, link)


def clean_str(value, max_len=200, required=True):
    """Trim, collapse whitespace, enforce a length limit. Returns '' if bad."""
    if value is None:
        return ""
    value = re.sub(r"\s+", " ", str(value)).strip()
    if required and not value:
        return ""
    return value[:max_len]


def clean_int(value, default=None, minimum=None, maximum=None):
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    if minimum is not None and n < minimum:
        return default
    if maximum is not None and n > maximum:
        return default
    return n


def clean_phone(value):
    value = re.sub(r"[^\d+\- ]", "", str(value or "")).strip()
    return value[:20] if 7 <= len(re.sub(r"\D", "", value)) <= 15 else ""


def clean_date(value):
    value = (value or "").strip()
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", value):
        return ""
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return ""
    return value


def pagination_params():
    per_page = clean_int(get_setting("items_per_page", "10"), 10, 5, 50) or 10
    page = clean_int(request.args.get("page", 1), 1, 1) or 1
    return page, per_page, (page - 1) * per_page


def page_window(total, page, per_page):
    pages = max(1, -(-total // per_page))
    return {"page": page, "pages": pages, "total": total,
            "has_prev": page > 1, "has_next": page < pages}


def sort_param(allowed, default):
    """Validate a ?sort= value against a whitelist of column -> SQL mappings."""
    key = request.args.get("sort", default)
    direction = request.args.get("dir", "desc").lower()
    if key not in allowed:
        key = default
    if direction not in ("asc", "desc"):
        direction = "desc"
    return allowed[key] + " " + direction.upper()


def minutes_between(start, end):
    """Whole minutes between two 'YYYY-MM-DD HH:MM:SS' strings, or None."""
    if not start or not end:
        return None
    try:
        a = datetime.strptime(start, "%Y-%m-%d %H:%M:%S")
        b = datetime.strptime(end, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return max(0, int((b - a).total_seconds() // 60))


def bar_chart_svg(pairs, color="#c2410c", height=180, unit=""):
    """Server-rendered SVG horizontal bar chart from live data (label, value)."""
    if not pairs:
        return Markup('<p class="empty">No data yet.</p>')
    max_v = max(v for _, v in pairs) or 1
    width = 560
    bar_h = 22
    gap = 10
    h = height if len(pairs) * (bar_h + gap) + 10 <= height else len(pairs) * (bar_h + gap) + 10
    label_w = 150
    rows = []
    y = 8
    for label, value in pairs:
        w = max(2, int((value / max_v) * (width - label_w - 60)))
        rows.append(
            f'<text x="0" y="{y + 15}" class="chart-label">{label}</text>'
            f'<rect x="{label_w}" y="{y}" width="{w}" height="{bar_h}" rx="4" fill="{color}"/>'
            f'<text x="{label_w + w + 8}" y="{y + 15}" class="chart-value">'
            f'{value}{unit}</text>')
        y += bar_h + gap
    return Markup(
        f'<svg viewBox="0 0 {width} {h}" class="chart" role="img" '
        f'aria-label="Bar chart">{"".join(rows)}</svg>')


def login_locked_out(email):
    key = (email.lower(), request.remote_addr or "")
    fails = [t for t in LOGIN_FAILURES.get(key, [])
             if datetime.now() - t < timedelta(minutes=LOCKOUT_MINUTES)]
    LOGIN_FAILURES[key] = fails
    return len(fails) >= MAX_LOGIN_FAILURES


def record_login_failure(email):
    key = (email.lower(), request.remote_addr or "")
    LOGIN_FAILURES.setdefault(key, []).append(datetime.now())


# ---------------------------------------------------------------- public
@app.route("/")
def index():
    db = get_db()
    stats = db.execute(
        "SELECT (SELECT COUNT(*) FROM incidents) AS incidents,"
        " (SELECT COUNT(*) FROM incidents WHERE status != 'completed') AS active,"
        " (SELECT COUNT(*) FROM stations) AS stations,"
        " (SELECT COUNT(*) FROM trucks WHERE status = 'available') AS trucks_ready,"
        " (SELECT COUNT(*) FROM users WHERE role = 'firefighter' AND status = 'active') AS crew,"
        " (SELECT COUNT(*) FROM hydrants WHERE status = 'Operational') AS hydrants_ok,"
        " (SELECT COUNT(*) FROM hydrants) AS hydrants_total"
    ).fetchone()
    avg = db.execute(
        "SELECT AVG((julianday(on_scene_at) - julianday(reported_at)) * 1440)"
        " AS avg_min FROM incidents WHERE on_scene_at IS NOT NULL"
    ).fetchone()
    latest = db.execute(
        "SELECT incidents.*, stations.name AS station_name FROM incidents "
        "LEFT JOIN stations ON stations.id = incidents.station_id "
        "ORDER BY reported_at DESC LIMIT 5"
    ).fetchall()
    return render_template("landing.html", stats=stats,
                           avg_response=round(avg["avg_min"], 1) if avg["avg_min"] else None,
                           latest=latest)


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if login_locked_out(email):
            flash("Too many failed attempts. Try again in 10 minutes.", "error")
            return render_template("login.html")
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and user["status"] == "active" and check_password_hash(
                user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True
            csrf_token()
            LOGIN_FAILURES.pop((email, request.remote_addr or ""), None)
            audit("login", "user", user["id"], f"{user['name']} logged in")
            flash(f"Welcome back, {user['name']}!", "success")
            return redirect(url_for("dashboard"))
        record_login_failure(email)
        flash("Wrong email or password, or the account is inactive.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("logout", "user", current_user()["id"], "Logged out")
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------- dashboard
@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = current_user()
    role = user["role"]
    stats = db.execute(
        "SELECT (SELECT COUNT(*) FROM incidents) AS total_incidents,"
        " (SELECT COUNT(*) FROM incidents WHERE status IN ('reported','dispatched','on_scene','contained')) AS active_incidents,"
        " (SELECT COUNT(*) FROM incidents WHERE status = 'reported') AS awaiting_dispatch,"
        " (SELECT COUNT(*) FROM stations) AS stations,"
        " (SELECT COUNT(*) FROM trucks WHERE status = 'available') AS trucks_ready,"
        " (SELECT COUNT(*) FROM trucks) AS trucks_total,"
        " (SELECT COUNT(*) FROM users WHERE role = 'firefighter' AND status = 'active') AS crew,"
        " (SELECT COUNT(*) FROM hydrants WHERE status != 'Operational') AS hydrants_faulty,"
        " (SELECT COUNT(*) FROM equipment WHERE condition IN ('Needs Repair','Out of Service')) AS equipment_faulty"
    ).fetchone()
    avg = db.execute(
        "SELECT AVG((julianday(on_scene_at) - julianday(reported_at)) * 1440) AS avg_min,"
        " AVG((julianday(dispatched_at) - julianday(reported_at)) * 1440) AS dispatch_min"
        " FROM incidents WHERE on_scene_at IS NOT NULL"
    ).fetchone()

    # Active incidents (everyone sees them; chiefs/firefighters see their station first)
    if role == "station_chief" and user["station_id"]:
        active = db.execute(
            "SELECT incidents.*, stations.name AS station_name, trucks.call_sign"
            " FROM incidents LEFT JOIN stations ON stations.id = incidents.station_id"
            " LEFT JOIN trucks ON trucks.id = incidents.truck_id"
            " WHERE incidents.status != 'completed' AND incidents.station_id = ?"
            " ORDER BY incidents.reported_at DESC LIMIT 8", (user["station_id"],)).fetchall()
    elif role == "firefighter" and user["station_id"]:
        active = db.execute(
            "SELECT incidents.*, stations.name AS station_name, trucks.call_sign"
            " FROM incidents LEFT JOIN stations ON stations.id = incidents.station_id"
            " LEFT JOIN trucks ON trucks.id = incidents.truck_id"
            " WHERE incidents.status != 'completed' AND incidents.station_id = ?"
            " ORDER BY incidents.reported_at DESC LIMIT 8", (user["station_id"],)).fetchall()
    else:
        active = db.execute(
            "SELECT incidents.*, stations.name AS station_name, trucks.call_sign"
            " FROM incidents LEFT JOIN stations ON stations.id = incidents.station_id"
            " LEFT JOIN trucks ON trucks.id = incidents.truck_id"
            " WHERE incidents.status != 'completed'"
            " ORDER BY incidents.reported_at DESC LIMIT 8").fetchall()

    recent = db.execute(
        "SELECT incidents.*, stations.name AS station_name FROM incidents "
        "LEFT JOIN stations ON stations.id = incidents.station_id "
        "ORDER BY reported_at DESC LIMIT 5").fetchall()
    feed = db.execute(
        "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT 8").fetchall()
    upcoming_drills = db.execute(
        "SELECT drills.*, stations.name AS station_name FROM drills "
        "JOIN stations ON stations.id = drills.station_id "
        "WHERE drill_date >= date('now') ORDER BY drill_date LIMIT 5").fetchall()
    service_due = db.execute(
        "SELECT trucks.*, stations.name AS station_name FROM trucks "
        "JOIN stations ON stations.id = trucks.station_id "
        "WHERE next_service_due <= date('now', '+30 days') "
        "ORDER BY next_service_due LIMIT 5").fetchall()
    hydrant_issues = db.execute(
        "SELECT hydrants.*, stations.name AS station_name FROM hydrants "
        "LEFT JOIN stations ON stations.id = hydrants.station_id "
        "WHERE hydrants.status != 'Operational' ORDER BY hydrants.code LIMIT 5").fetchall()
    my_station_crew = []
    if user["station_id"]:
        my_station_crew = db.execute(
            "SELECT * FROM users WHERE station_id = ? AND role = 'firefighter'"
            " AND status = 'active' ORDER BY name", (user["station_id"],)).fetchall()
    by_type = db.execute(
        "SELECT incident_type, COUNT(*) AS n FROM incidents GROUP BY incident_type"
        " ORDER BY n DESC").fetchall()
    chart = bar_chart_svg([(r["incident_type"], r["n"]) for r in by_type])
    return render_template("dashboard.html", stats=stats, active=active,
                           recent=recent, feed=feed,
                           upcoming_drills=upcoming_drills,
                           service_due=service_due,
                           hydrant_issues=hydrant_issues,
                           my_station_crew=my_station_crew,
                           chart=chart,
                           avg_response=round(avg["avg_min"], 1) if avg["avg_min"] else None,
                           avg_dispatch=round(avg["dispatch_min"], 1) if avg["dispatch_min"] else None)


# ---------------------------------------------------------------- incidents
INCIDENT_SORTS = {
    "reported_at": "incidents.reported_at",
    "severity": "CASE incidents.severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 "
                "WHEN 'Medium' THEN 2 ELSE 1 END",
    "status": "incidents.status",
    "type": "incidents.incident_type",
}


@app.route("/incidents")
@login_required
def incidents():
    db = get_db()
    user = current_user()
    q = clean_str(request.args.get("q", ""), 100, required=False)
    status = request.args.get("status", "")
    itype = request.args.get("type", "")
    severity = request.args.get("severity", "")
    station_id = clean_int(request.args.get("station", ""), None, 1)
    order = sort_param(INCIDENT_SORTS, "reported_at")
    page, per_page, offset = pagination_params()

    query = ("SELECT incidents.*, stations.name AS station_name, trucks.call_sign "
             "FROM incidents LEFT JOIN stations ON stations.id = incidents.station_id "
             "LEFT JOIN trucks ON trucks.id = incidents.truck_id WHERE 1=1")
    count_q = "SELECT COUNT(*) AS n FROM incidents WHERE 1=1"
    params, cparams = [], []
    if q:
        query += " AND (incidents.location LIKE ? OR incidents.caller_name LIKE ? OR incidents.description LIKE ?)"
        count_q += " AND (location LIKE ? OR caller_name LIKE ? OR description LIKE ?)"
        params += [f"%{q}%"] * 3
        cparams += [f"%{q}%"] * 3
    if status in INCIDENT_STATUSES:
        query += " AND incidents.status = ?"
        count_q += " AND status = ?"
        params.append(status)
        cparams.append(status)
    if itype in INCIDENT_TYPES:
        query += " AND incidents.incident_type = ?"
        count_q += " AND incident_type = ?"
        params.append(itype)
        cparams.append(itype)
    if severity in SEVERITIES:
        query += " AND incidents.severity = ?"
        count_q += " AND severity = ?"
        params.append(severity)
        cparams.append(severity)
    if station_id:
        query += " AND incidents.station_id = ?"
        count_q += " AND station_id = ?"
        params.append(station_id)
        cparams.append(station_id)
    total = db.execute(count_q, cparams).fetchone()["n"]
    query += f" ORDER BY {order} LIMIT ? OFFSET ?"
    rows = db.execute(query, params + [per_page, offset]).fetchall()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    return render_template("incidents.html", incidents=rows, stations=stations,
                           filters={"q": q, "status": status, "type": itype,
                                    "severity": severity, "station": station_id or "",
                                    "sort": request.args.get("sort", "reported_at"),
                                    "dir": request.args.get("dir", "desc")},
                           pagination=page_window(total, page, per_page))


@app.route("/incidents/new", methods=["GET", "POST"])
@login_required
@role_required(*CAN_CREATE_INCIDENT)
def incident_new():
    db = get_db()
    user = current_user()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    trucks = db.execute(
        "SELECT id, call_sign FROM trucks WHERE status = 'available' ORDER BY call_sign"
    ).fetchall()
    if request.method == "POST":
        caller = clean_str(request.form.get("caller_name"), 80)
        phone = clean_phone(request.form.get("caller_phone"))
        location = clean_str(request.form.get("location"), 200)
        itype = request.form.get("incident_type", "")
        severity = request.form.get("severity", "")
        description = clean_str(request.form.get("description"), 1000, required=False)
        station_id = clean_int(request.form.get("station_id"), None, 1)
        truck_id = clean_int(request.form.get("truck_id"), None, 1)
        errors = []
        if not caller:
            errors.append("Caller name is required.")
        if not phone:
            errors.append("A valid caller phone number is required.")
        if not location:
            errors.append("Location is required.")
        if itype not in INCIDENT_TYPES:
            errors.append("Choose a valid incident type.")
        if severity not in SEVERITIES:
            errors.append("Choose a valid severity.")
        if station_id and not db.execute("SELECT id FROM stations WHERE id = ?",
                                         (station_id,)).fetchone():
            errors.append("Unknown station.")
        if truck_id and not db.execute("SELECT id FROM trucks WHERE id = ?",
                                       (truck_id,)).fetchone():
            errors.append("Unknown truck.")
        if user["role"] == "station_chief" and station_id and station_id != user["station_id"]:
            errors.append("A station chief can only report incidents for their own station.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("incident_form.html", stations=stations,
                                   trucks=trucks, incident=None)
        cur = db.execute(
            "INSERT INTO incidents (caller_name, caller_phone, location, incident_type,"
            " severity, status, description, station_id, truck_id, reported_by)"
            " VALUES (?, ?, ?, ?, ?, 'reported', ?, ?, ?, ?)",
            (caller, phone, location, itype, severity, description,
             station_id, truck_id, user["id"]))
        db.commit()
        incident_id = cur.lastrowid
        audit("incident.create", "incident", incident_id,
              f"{itype} ({severity}) reported at {location}")
        notify_roles({"dispatcher", "station_chief", "admin", "super_admin"},
                     "New incident reported",
                     f"{itype} — {severity} severity at {location}.",
                     f"/incidents/{incident_id}")
        flash("Incident reported and logged.", "success")
        return redirect(url_for("incident_detail", incident_id=incident_id))
    return render_template("incident_form.html", stations=stations, trucks=trucks,
                           incident=None)


@app.route("/incidents/<int:incident_id>")
@login_required
def incident_detail(incident_id):
    db = get_db()
    incident = db.execute(
        "SELECT incidents.*, stations.name AS station_name, trucks.call_sign,"
        " users.name AS reporter_name FROM incidents "
        "LEFT JOIN stations ON stations.id = incidents.station_id "
        "LEFT JOIN trucks ON trucks.id = incidents.truck_id "
        "LEFT JOIN users ON users.id = incidents.reported_by "
        "WHERE incidents.id = ?", (incident_id,)).fetchone()
    if incident is None:
        abort(404)
    attachments = db.execute(
        "SELECT attachments.*, users.name AS uploader FROM attachments "
        "LEFT JOIN users ON users.id = attachments.uploaded_by "
        "WHERE incident_id = ? ORDER BY created_at DESC", (incident_id,)).fetchall()
    timeline = [("Reported", incident["reported_at"]),
                ("Dispatched", incident["dispatched_at"]),
                ("On Scene", incident["on_scene_at"]),
                ("Contained", incident["contained_at"]),
                ("Completed", incident["completed_at"])]
    response_min = minutes_between(incident["reported_at"], incident["on_scene_at"])
    dispatch_min = minutes_between(incident["reported_at"], incident["dispatched_at"])
    available_trucks = db.execute(
        "SELECT id, call_sign, vehicle_type FROM trucks"
        " WHERE status = 'available' OR id = ? ORDER BY call_sign",
        (incident["truck_id"] or -1,)).fetchall()
    return render_template("incident_detail.html", incident=incident,
                           attachments=attachments, timeline=timeline,
                           response_min=response_min, dispatch_min=dispatch_min,
                           available_trucks=available_trucks,
                           next_status=STATUS_NEXT.get(incident["status"]))


@app.route("/incidents/<int:incident_id>/advance", methods=["POST"])
@login_required
@role_required(*CAN_DISPATCH)
def incident_advance(incident_id):
    db = get_db()
    user = current_user()
    incident = db.execute("SELECT * FROM incidents WHERE id = ?",
                          (incident_id,)).fetchone()
    if incident is None:
        abort(404)
    nxt = STATUS_NEXT.get(incident["status"])
    if not nxt:
        flash("This incident is already completed.", "error")
        return redirect(url_for("incident_detail", incident_id=incident_id))
    if user["role"] == "station_chief" and incident["station_id"] \
            and incident["station_id"] != user["station_id"]:
        abort(403, description="That incident belongs to another station.")
    truck_id = clean_int(request.form.get("truck_id"), None, 1)
    if nxt == "dispatched":
        if not truck_id:
            truck_id = incident["truck_id"]
        if not truck_id:
            flash("Choose a truck to dispatch before advancing.", "error")
            return redirect(url_for("incident_detail", incident_id=incident_id))
        truck = db.execute("SELECT * FROM trucks WHERE id = ?", (truck_id,)).fetchone()
        if not truck:
            flash("Unknown truck.", "error")
            return redirect(url_for("incident_detail", incident_id=incident_id))
        db.execute("UPDATE trucks SET status = 'on_call' WHERE id = ?", (truck_id,))
        if incident["truck_id"] and incident["truck_id"] != truck_id:
            db.execute("UPDATE trucks SET status = 'available' WHERE id = ?",
                       (incident["truck_id"],))
    db.execute(
        f"UPDATE incidents SET status = ?, {STATUS_TS[nxt]} = datetime('now'),"
        " truck_id = COALESCE(?, truck_id) WHERE id = ?",
        (nxt, truck_id if nxt == "dispatched" else None, incident_id))
    if nxt == "completed" and incident["truck_id"]:
        db.execute("UPDATE trucks SET status = 'available' WHERE id = ?",
                   (incident["truck_id"],))
    db.commit()
    audit("incident.status", "incident", incident_id,
          f"Status changed {incident['status']} -> {nxt}")
    notify_roles({"station_chief", "dispatcher", "admin", "super_admin"},
                 f"Incident #{incident_id} — {STATUS_LABELS[nxt]}",
                 f"{incident['incident_type']} at {incident['location']} is now {STATUS_LABELS[nxt]}.",
                 f"/incidents/{incident_id}")
    flash(f"Incident moved to {STATUS_LABELS[nxt]}.", "success")
    return redirect(url_for("incident_detail", incident_id=incident_id))


@app.route("/incidents/<int:incident_id>/edit", methods=["GET", "POST"])
@login_required
@role_required(*CAN_EDIT_INCIDENT)
def incident_edit(incident_id):
    db = get_db()
    user = current_user()
    incident = db.execute("SELECT * FROM incidents WHERE id = ?",
                          (incident_id,)).fetchone()
    if incident is None:
        abort(404)
    if user["role"] == "station_chief" and incident["station_id"] \
            and incident["station_id"] != user["station_id"]:
        abort(403, description="That incident belongs to another station.")
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    trucks = db.execute("SELECT id, call_sign FROM trucks ORDER BY call_sign").fetchall()
    if request.method == "POST":
        caller = clean_str(request.form.get("caller_name"), 80)
        phone = clean_phone(request.form.get("caller_phone"))
        location = clean_str(request.form.get("location"), 200)
        itype = request.form.get("incident_type", "")
        severity = request.form.get("severity", "")
        description = clean_str(request.form.get("description"), 1000, required=False)
        station_id = clean_int(request.form.get("station_id"), None, 1)
        truck_id = clean_int(request.form.get("truck_id"), None, 1)
        if not caller or not phone or not location or itype not in INCIDENT_TYPES \
                or severity not in SEVERITIES:
            flash("Please fill in every field correctly.", "error")
            return render_template("incident_form.html", stations=stations,
                                   trucks=trucks, incident=incident)
        db.execute(
            "UPDATE incidents SET caller_name = ?, caller_phone = ?, location = ?,"
            " incident_type = ?, severity = ?, description = ?, station_id = ?,"
            " truck_id = ? WHERE id = ?",
            (caller, phone, location, itype, severity, description,
             station_id, truck_id, incident_id))
        db.commit()
        audit("incident.update", "incident", incident_id,
              f"Details updated for {itype} at {location}")
        flash("Incident updated.", "success")
        return redirect(url_for("incident_detail", incident_id=incident_id))
    return render_template("incident_form.html", stations=stations, trucks=trucks,
                           incident=incident)


@app.route("/incidents/<int:incident_id>/delete", methods=["POST"])
@login_required
@role_required(*CAN_DELETE_INCIDENT)
def incident_delete(incident_id):
    db = get_db()
    incident = db.execute("SELECT * FROM incidents WHERE id = ?",
                          (incident_id,)).fetchone()
    if incident is None:
        abort(404)
    db.execute("DELETE FROM incidents WHERE id = ?", (incident_id,))
    db.commit()
    audit("incident.delete", "incident", incident_id,
          f"Deleted {incident['incident_type']} at {incident['location']}")
    flash("Incident deleted.", "success")
    return redirect(url_for("incidents"))


@app.route("/incidents/<int:incident_id>/upload", methods=["POST"])
@login_required
@role_required(*CAN_CREATE_INCIDENT)
def incident_upload(incident_id):
    db = get_db()
    incident = db.execute("SELECT * FROM incidents WHERE id = ?",
                          (incident_id,)).fetchone()
    if incident is None:
        abort(404)
    file = request.files.get("file")
    if not file or not file.filename:
        flash("Choose a file to upload.", "error")
        return redirect(url_for("incident_detail", incident_id=incident_id))
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_EXTENSIONS:
        flash("Only PNG, JPG and PDF files are allowed.", "error")
        return redirect(url_for("incident_detail", incident_id=incident_id))
    stored = f"{uuid.uuid4().hex}.{ext}"
    path = os.path.join(app.config["UPLOAD_FOLDER"], stored)
    file.save(path)
    size = os.path.getsize(path)
    db.execute(
        "INSERT INTO attachments (incident_id, stored_name, original_name, size_bytes,"
        " uploaded_by) VALUES (?, ?, ?, ?, ?)",
        (incident_id, stored, secure_filename(file.filename), size,
         current_user()["id"]))
    db.commit()
    audit("incident.upload", "incident", incident_id,
          f"Uploaded {secure_filename(file.filename)} ({size} bytes)")
    flash("File attached to the incident.", "success")
    return redirect(url_for("incident_detail", incident_id=incident_id))


@app.route("/attachments/<int:attachment_id>")
@login_required
def attachment_download(attachment_id):
    db = get_db()
    row = db.execute("SELECT * FROM attachments WHERE id = ?",
                     (attachment_id,)).fetchone()
    if row is None:
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], row["stored_name"],
                               as_attachment=True,
                               download_name=row["original_name"])


# ---------------------------------------------------------------- stations
@app.route("/stations")
@login_required
def stations():
    db = get_db()
    page, per_page, offset = pagination_params()
    total = db.execute("SELECT COUNT(*) AS n FROM stations").fetchone()["n"]
    rows = db.execute(
        "SELECT stations.*, users.name AS chief_name,"
        " (SELECT COUNT(*) FROM trucks WHERE station_id = stations.id) AS trucks,"
        " (SELECT COUNT(*) FROM incidents WHERE station_id = stations.id"
        "   AND status != 'completed') AS active_incidents"
        " FROM stations LEFT JOIN users ON users.id = stations.chief_id"
        " ORDER BY stations.name LIMIT ? OFFSET ?", (per_page, offset)).fetchall()
    return render_template("stations.html", stations=rows,
                           pagination=page_window(total, page, per_page))


@app.route("/stations/new", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_STATIONS)
def station_new():
    db = get_db()
    chiefs = db.execute(
        "SELECT id, name FROM users WHERE role = 'station_chief' ORDER BY name"
    ).fetchall()
    if request.method == "POST":
        name = clean_str(request.form.get("name"), 100)
        address = clean_str(request.form.get("address"), 200)
        area = clean_str(request.form.get("area"), 200)
        phone = clean_phone(request.form.get("phone"))
        chief_id = clean_int(request.form.get("chief_id"), None, 1)
        if not name or not address or not area:
            flash("Name, address and coverage area are required.", "error")
            return render_template("station_form.html", station=None, chiefs=chiefs)
        try:
            cur = db.execute(
                "INSERT INTO stations (name, address, area, phone, chief_id)"
                " VALUES (?, ?, ?, ?, ?)", (name, address, area, phone, chief_id))
            db.commit()
        except sqlite3.IntegrityError:
            flash("A station with that name already exists.", "error")
            return render_template("station_form.html", station=None, chiefs=chiefs)
        audit("station.create", "station", cur.lastrowid, f"Station '{name}' created")
        flash("Station added.", "success")
        return redirect(url_for("stations"))
    return render_template("station_form.html", station=None, chiefs=chiefs)


@app.route("/stations/<int:station_id>")
@login_required
def station_detail(station_id):
    db = get_db()
    station = db.execute(
        "SELECT stations.*, users.name AS chief_name FROM stations "
        "LEFT JOIN users ON users.id = stations.chief_id WHERE stations.id = ?",
        (station_id,)).fetchone()
    if station is None:
        abort(404)
    trucks = db.execute("SELECT * FROM trucks WHERE station_id = ? ORDER BY call_sign",
                        (station_id,)).fetchall()
    crew = db.execute("SELECT * FROM users WHERE station_id = ? ORDER BY role, name",
                      (station_id,)).fetchall()
    incidents = db.execute(
        "SELECT * FROM incidents WHERE station_id = ? ORDER BY reported_at DESC LIMIT 10",
        (station_id,)).fetchall()
    equipment = db.execute("SELECT * FROM equipment WHERE station_id = ? ORDER BY name",
                           (station_id,)).fetchall()
    hydrants = db.execute("SELECT * FROM hydrants WHERE station_id = ? ORDER BY code",
                          (station_id,)).fetchall()
    return render_template("station_detail.html", station=station, trucks=trucks,
                           crew=crew, incidents=incidents, equipment=equipment,
                           hydrants=hydrants)


@app.route("/stations/<int:station_id>/edit", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_STATIONS)
def station_edit(station_id):
    db = get_db()
    station = db.execute("SELECT * FROM stations WHERE id = ?", (station_id,)).fetchone()
    if station is None:
        abort(404)
    chiefs = db.execute(
        "SELECT id, name FROM users WHERE role = 'station_chief' ORDER BY name"
    ).fetchall()
    if request.method == "POST":
        name = clean_str(request.form.get("name"), 100)
        address = clean_str(request.form.get("address"), 200)
        area = clean_str(request.form.get("area"), 200)
        phone = clean_phone(request.form.get("phone"))
        chief_id = clean_int(request.form.get("chief_id"), None, 1)
        if not name or not address or not area:
            flash("Name, address and coverage area are required.", "error")
            return render_template("station_form.html", station=station, chiefs=chiefs)
        try:
            db.execute("UPDATE stations SET name = ?, address = ?, area = ?,"
                       " phone = ?, chief_id = ? WHERE id = ?",
                       (name, address, area, phone, chief_id, station_id))
            db.commit()
        except sqlite3.IntegrityError:
            flash("A station with that name already exists.", "error")
            return render_template("station_form.html", station=station, chiefs=chiefs)
        audit("station.update", "station", station_id, f"Station '{name}' updated")
        flash("Station updated.", "success")
        return redirect(url_for("station_detail", station_id=station_id))
    return render_template("station_form.html", station=station, chiefs=chiefs)


@app.route("/stations/<int:station_id>/delete", methods=["POST"])
@login_required
@role_required(*CAN_MANAGE_STATIONS)
def station_delete(station_id):
    db = get_db()
    station = db.execute("SELECT * FROM stations WHERE id = ?", (station_id,)).fetchone()
    if station is None:
        abort(404)
    db.execute("DELETE FROM stations WHERE id = ?", (station_id,))
    db.commit()
    audit("station.delete", "station", station_id, f"Station '{station['name']}' deleted")
    flash("Station deleted (its trucks, equipment and drills went with it).", "success")
    return redirect(url_for("stations"))


# ---------------------------------------------------------------- trucks
TRUCK_SORTS = {"call_sign": "trucks.call_sign", "status": "trucks.status",
               "next_service_due": "trucks.next_service_due",
               "mileage_km": "trucks.mileage_km"}


@app.route("/trucks")
@login_required
def trucks():
    db = get_db()
    q = clean_str(request.args.get("q", ""), 100, required=False)
    status = request.args.get("status", "")
    vtype = request.args.get("type", "")
    station_id = clean_int(request.args.get("station", ""), None, 1)
    order = sort_param(TRUCK_SORTS, "call_sign")
    page, per_page, offset = pagination_params()
    query = ("SELECT trucks.*, stations.name AS station_name FROM trucks "
             "JOIN stations ON stations.id = trucks.station_id WHERE 1=1")
    count_q = "SELECT COUNT(*) AS n FROM trucks WHERE 1=1"
    params, cparams = [], []
    if q:
        query += " AND (trucks.call_sign LIKE ? OR trucks.notes LIKE ?)"
        count_q += " AND (call_sign LIKE ? OR notes LIKE ?)"
        params += [f"%{q}%"] * 2
        cparams += [f"%{q}%"] * 2
    if status in TRUCK_STATUSES:
        query += " AND trucks.status = ?"
        count_q += " AND status = ?"
        params.append(status)
        cparams.append(status)
    if vtype in VEHICLE_TYPES:
        query += " AND trucks.vehicle_type = ?"
        count_q += " AND vehicle_type = ?"
        params.append(vtype)
        cparams.append(vtype)
    if station_id:
        query += " AND trucks.station_id = ?"
        count_q += " AND station_id = ?"
        params.append(station_id)
        cparams.append(station_id)
    total = db.execute(count_q, cparams).fetchone()["n"]
    rows = db.execute(query + f" ORDER BY {order} LIMIT ? OFFSET ?",
                      params + [per_page, offset]).fetchall()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    return render_template("trucks.html", trucks=rows, stations=stations,
                           filters={"q": q, "status": status, "type": vtype,
                                    "station": station_id or "",
                                    "sort": request.args.get("sort", "call_sign"),
                                    "dir": request.args.get("dir", "asc")},
                           pagination=page_window(total, page, per_page))


@app.route("/trucks/new", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_TRUCKS)
def truck_new():
    db = get_db()
    user = current_user()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    if request.method == "POST":
        call_sign = clean_str(request.form.get("call_sign"), 40)
        vtype = request.form.get("vehicle_type", "")
        station_id = clean_int(request.form.get("station_id"), None, 1)
        status = request.form.get("status", "available")
        last_service = clean_date(request.form.get("last_service"))
        next_due = clean_date(request.form.get("next_service_due"))
        mileage = clean_int(request.form.get("mileage_km"), 0, 0)
        notes = clean_str(request.form.get("notes"), 500, required=False)
        if not call_sign or vtype not in VEHICLE_TYPES or not station_id \
                or status not in TRUCK_STATUSES:
            flash("Please fill in every field correctly.", "error")
            return render_template("truck_form.html", truck=None, stations=stations)
        if not can_manage_station(user, station_id):
            abort(403, description="You can only add trucks to your own station.")
        try:
            cur = db.execute(
                "INSERT INTO trucks (call_sign, vehicle_type, station_id, status,"
                " last_service, next_service_due, mileage_km, notes)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (call_sign, vtype, station_id, status, last_service or None,
                 next_due or None, mileage, notes))
            db.commit()
        except sqlite3.IntegrityError:
            flash("A truck with that call sign already exists.", "error")
            return render_template("truck_form.html", truck=None, stations=stations)
        audit("truck.create", "truck", cur.lastrowid, f"Truck '{call_sign}' added")
        flash("Truck added.", "success")
        return redirect(url_for("trucks"))
    return render_template("truck_form.html", truck=None, stations=stations)


@app.route("/trucks/<int:truck_id>")
@login_required
def truck_detail(truck_id):
    db = get_db()
    truck = db.execute(
        "SELECT trucks.*, stations.name AS station_name FROM trucks "
        "JOIN stations ON stations.id = trucks.station_id WHERE trucks.id = ?",
        (truck_id,)).fetchone()
    if truck is None:
        abort(404)
    history = db.execute(
        "SELECT maintenance.*, users.name AS creator FROM maintenance "
        "LEFT JOIN users ON users.id = maintenance.created_by "
        "WHERE truck_id = ? ORDER BY service_date DESC", (truck_id,)).fetchall()
    active_incidents = db.execute(
        "SELECT * FROM incidents WHERE truck_id = ? AND status != 'completed'"
        " ORDER BY reported_at DESC", (truck_id,)).fetchall()
    return render_template("truck_detail.html", truck=truck, history=history,
                           active_incidents=active_incidents)


@app.route("/trucks/<int:truck_id>/edit", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_TRUCKS)
def truck_edit(truck_id):
    db = get_db()
    user = current_user()
    truck = db.execute("SELECT * FROM trucks WHERE id = ?", (truck_id,)).fetchone()
    if truck is None:
        abort(404)
    if not can_manage_station(user, truck["station_id"]):
        abort(403, description="That truck belongs to another station.")
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    if request.method == "POST":
        call_sign = clean_str(request.form.get("call_sign"), 40)
        vtype = request.form.get("vehicle_type", "")
        station_id = clean_int(request.form.get("station_id"), None, 1)
        status = request.form.get("status", "available")
        last_service = clean_date(request.form.get("last_service"))
        next_due = clean_date(request.form.get("next_service_due"))
        mileage = clean_int(request.form.get("mileage_km"), 0, 0)
        notes = clean_str(request.form.get("notes"), 500, required=False)
        if not call_sign or vtype not in VEHICLE_TYPES or not station_id \
                or status not in TRUCK_STATUSES:
            flash("Please fill in every field correctly.", "error")
            return render_template("truck_form.html", truck=truck, stations=stations)
        if not can_manage_station(user, station_id):
            abort(403, description="You can only move trucks to your own station.")
        try:
            db.execute("UPDATE trucks SET call_sign = ?, vehicle_type = ?,"
                       " station_id = ?, status = ?, last_service = ?,"
                       " next_service_due = ?, mileage_km = ?, notes = ? WHERE id = ?",
                       (call_sign, vtype, station_id, status,
                        last_service or None, next_due or None, mileage, notes, truck_id))
            db.commit()
        except sqlite3.IntegrityError:
            flash("A truck with that call sign already exists.", "error")
            return render_template("truck_form.html", truck=truck, stations=stations)
        audit("truck.update", "truck", truck_id, f"Truck '{call_sign}' updated")
        flash("Truck updated.", "success")
        return redirect(url_for("truck_detail", truck_id=truck_id))
    return render_template("truck_form.html", truck=truck, stations=stations)


@app.route("/trucks/<int:truck_id>/delete", methods=["POST"])
@login_required
@role_required(*CAN_MANAGE_TRUCKS)
def truck_delete(truck_id):
    db = get_db()
    user = current_user()
    truck = db.execute("SELECT * FROM trucks WHERE id = ?", (truck_id,)).fetchone()
    if truck is None:
        abort(404)
    if not can_manage_station(user, truck["station_id"]):
        abort(403, description="That truck belongs to another station.")
    db.execute("DELETE FROM trucks WHERE id = ?", (truck_id,))
    db.commit()
    audit("truck.delete", "truck", truck_id, f"Truck '{truck['call_sign']}' deleted")
    flash("Truck deleted (its maintenance history went with it).", "success")
    return redirect(url_for("trucks"))


@app.route("/trucks/<int:truck_id>/maintenance", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_MAINTENANCE)
def maintenance_add(truck_id):
    db = get_db()
    user = current_user()
    truck = db.execute("SELECT * FROM trucks WHERE id = ?", (truck_id,)).fetchone()
    if truck is None:
        abort(404)
    if user["role"] == "station_chief" and truck["station_id"] != user["station_id"]:
        abort(403, description="That truck belongs to another station.")
    if request.method == "POST":
        service_date = clean_date(request.form.get("service_date"))
        service_type = request.form.get("service_type", "")
        description = clean_str(request.form.get("description"), 500)
        cost = clean_int(request.form.get("cost_pkr"), 0, 0)
        performed_by = clean_str(request.form.get("performed_by"), 100, required=False)
        next_due = clean_date(request.form.get("next_due"))
        if not service_date or service_type not in SERVICE_TYPES or not description:
            flash("Date, service type and description are required.", "error")
            return render_template("maintenance_form.html", truck=truck)
        db.execute(
            "INSERT INTO maintenance (truck_id, service_date, service_type, description,"
            " cost_pkr, performed_by, next_due, created_by)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (truck_id, service_date, service_type, description, cost,
             performed_by, next_due or None, user["id"]))
        if next_due:
            db.execute("UPDATE trucks SET last_service = ?, next_service_due = ?"
                       " WHERE id = ?", (service_date, next_due, truck_id))
        db.commit()
        audit("maintenance.create", "truck", truck_id,
              f"{service_type} recorded for {truck['call_sign']} on {service_date}")
        flash("Maintenance record added.", "success")
        return redirect(url_for("truck_detail", truck_id=truck_id))
    return render_template("maintenance_form.html", truck=truck)


# ---------------------------------------------------------------- personnel
@app.route("/personnel")
@login_required
def personnel():
    db = get_db()
    q = clean_str(request.args.get("q", ""), 100, required=False)
    role = request.args.get("role", "")
    station_id = clean_int(request.args.get("station", ""), None, 1)
    shift = request.args.get("shift", "")
    status = request.args.get("status", "")
    page, per_page, offset = pagination_params()
    query = ("SELECT users.*, stations.name AS station_name FROM users "
             "LEFT JOIN stations ON stations.id = users.station_id WHERE 1=1")
    count_q = "SELECT COUNT(*) AS n FROM users WHERE 1=1"
    params, cparams = [], []
    if q:
        query += " AND (users.name LIKE ? OR users.email LIKE ?)"
        count_q += " AND (name LIKE ? OR email LIKE ?)"
        params += [f"%{q}%"] * 2
        cparams += [f"%{q}%"] * 2
    if role in ROLES:
        query += " AND users.role = ?"
        count_q += " AND role = ?"
        params.append(role)
        cparams.append(role)
    if station_id:
        query += " AND users.station_id = ?"
        count_q += " AND station_id = ?"
        params.append(station_id)
        cparams.append(station_id)
    if shift in SHIFTS:
        query += " AND users.shift = ?"
        count_q += " AND shift = ?"
        params.append(shift)
        cparams.append(shift)
    if status in ("active", "on_leave", "inactive"):
        query += " AND users.status = ?"
        count_q += " AND status = ?"
        params.append(status)
        cparams.append(status)
    total = db.execute(count_q, cparams).fetchone()["n"]
    rows = db.execute(query + " ORDER BY users.name LIMIT ? OFFSET ?",
                      params + [per_page, offset]).fetchall()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    return render_template("personnel.html", people=rows, stations=stations,
                           filters={"q": q, "role": role,
                                    "station": station_id or "", "shift": shift,
                                    "status": status},
                           pagination=page_window(total, page, per_page))


@app.route("/personnel/new", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_PERSONNEL)
def personnel_new():
    db = get_db()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    if request.method == "POST":
        name = clean_str(request.form.get("name"), 80)
        email = clean_str(request.form.get("email"), 120).lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        rank = request.form.get("rank", "") or None
        shift = request.form.get("shift", "") or None
        phone = clean_phone(request.form.get("phone"))
        station_id = clean_int(request.form.get("station_id"), None, 1)
        if not name or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email) \
                or len(password) < 8 or role not in ROLES \
                or (rank and rank not in RANKS) or (shift and shift not in SHIFTS):
            flash("Please fill in every field correctly (password needs 8+ characters).",
                  "error")
            return render_template("personnel_form.html", person=None, stations=stations)
        try:
            cur = db.execute(
                "INSERT INTO users (name, email, password_hash, role, rank, shift,"
                " phone, station_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (name, email, generate_password_hash(password), role, rank, shift,
                 phone, station_id))
            db.commit()
        except sqlite3.IntegrityError:
            flash("That email is already registered.", "error")
            return render_template("personnel_form.html", person=None, stations=stations)
        audit("user.create", "user", cur.lastrowid, f"Account created: {name} ({role})")
        flash("Person added to the roster.", "success")
        return redirect(url_for("personnel"))
    return render_template("personnel_form.html", person=None, stations=stations)


@app.route("/personnel/<int:user_id>/edit", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_PERSONNEL)
def personnel_edit(user_id):
    db = get_db()
    person = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if person is None:
        abort(404)
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    if request.method == "POST":
        name = clean_str(request.form.get("name"), 80)
        role = request.form.get("role", "")
        rank = request.form.get("rank", "") or None
        shift = request.form.get("shift", "") or None
        phone = clean_phone(request.form.get("phone"))
        station_id = clean_int(request.form.get("station_id"), None, 1)
        status = request.form.get("status", "active")
        new_password = request.form.get("new_password", "")
        if not name or role not in ROLES or (rank and rank not in RANKS) \
                or (shift and shift not in SHIFTS) \
                or status not in ("active", "on_leave", "inactive") \
                or (new_password and len(new_password) < 8):
            flash("Please fill in every field correctly.", "error")
            return render_template("personnel_form.html", person=person,
                                   stations=stations)
        db.execute(
            "UPDATE users SET name = ?, role = ?, rank = ?, shift = ?, phone = ?,"
            " station_id = ?, status = ? WHERE id = ?",
            (name, role, rank, shift, phone, station_id, status, user_id))
        if new_password:
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (generate_password_hash(new_password), user_id))
        db.commit()
        audit("user.update", "user", user_id, f"Account updated: {name} ({role})")
        flash("Personnel record updated.", "success")
        return redirect(url_for("personnel"))
    return render_template("personnel_form.html", person=person, stations=stations)


@app.route("/personnel/<int:user_id>/delete", methods=["POST"])
@login_required
@role_required(*CAN_MANAGE_PERSONNEL)
def personnel_delete(user_id):
    db = get_db()
    if user_id == current_user()["id"]:
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("personnel"))
    person = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if person is None:
        abort(404)
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    audit("user.delete", "user", user_id, f"Account deleted: {person['name']}")
    flash("Personnel record deleted.", "success")
    return redirect(url_for("personnel"))


# ---------------------------------------------------------------- equipment
@app.route("/equipment")
@login_required
def equipment():
    db = get_db()
    q = clean_str(request.args.get("q", ""), 100, required=False)
    category = request.args.get("category", "")
    condition = request.args.get("condition", "")
    station_id = clean_int(request.args.get("station", ""), None, 1)
    page, per_page, offset = pagination_params()
    query = ("SELECT equipment.*, stations.name AS station_name FROM equipment "
             "JOIN stations ON stations.id = equipment.station_id WHERE 1=1")
    count_q = "SELECT COUNT(*) AS n FROM equipment WHERE 1=1"
    params, cparams = [], []
    if q:
        query += " AND equipment.name LIKE ?"
        count_q += " AND name LIKE ?"
        params.append(f"%{q}%")
        cparams.append(f"%{q}%")
    if category in EQUIPMENT_CATEGORIES:
        query += " AND equipment.category = ?"
        count_q += " AND category = ?"
        params.append(category)
        cparams.append(category)
    if condition in CONDITIONS:
        query += " AND equipment.condition = ?"
        count_q += " AND condition = ?"
        params.append(condition)
        cparams.append(condition)
    if station_id:
        query += " AND equipment.station_id = ?"
        count_q += " AND station_id = ?"
        params.append(station_id)
        cparams.append(station_id)
    total = db.execute(count_q, cparams).fetchone()["n"]
    rows = db.execute(query + " ORDER BY equipment.name LIMIT ? OFFSET ?",
                      params + [per_page, offset]).fetchall()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    return render_template("equipment.html", items=rows, stations=stations,
                           filters={"q": q, "category": category,
                                    "condition": condition,
                                    "station": station_id or ""},
                           pagination=page_window(total, page, per_page))


@app.route("/equipment/new", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_EQUIPMENT)
def equipment_new():
    return _equipment_save(None)


@app.route("/equipment/<int:item_id>/edit", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_EQUIPMENT)
def equipment_edit(item_id):
    db = get_db()
    item = db.execute("SELECT * FROM equipment WHERE id = ?", (item_id,)).fetchone()
    if item is None:
        abort(404)
    if not can_manage_station(current_user(), item["station_id"]):
        abort(403, description="That item belongs to another station.")
    return _equipment_save(item)


def _equipment_save(item):
    db = get_db()
    user = current_user()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    if request.method == "POST":
        name = clean_str(request.form.get("name"), 120)
        category = request.form.get("category", "")
        quantity = clean_int(request.form.get("quantity"), None, 0, 100000)
        condition = request.form.get("condition", "Good")
        station_id = clean_int(request.form.get("station_id"), None, 1)
        note = clean_str(request.form.get("location_note"), 200, required=False)
        if not name or category not in EQUIPMENT_CATEGORIES \
                or quantity is None or condition not in CONDITIONS or not station_id:
            flash("Please fill in every field correctly.", "error")
            return render_template("equipment_form.html", item=item, stations=stations)
        if not can_manage_station(user, station_id):
            abort(403, description="You can only add equipment to your own station.")
        if item is None:
            cur = db.execute(
                "INSERT INTO equipment (name, category, quantity, condition,"
                " station_id, location_note) VALUES (?, ?, ?, ?, ?, ?)",
                (name, category, quantity, condition, station_id, note))
            db.commit()
            audit("equipment.create", "equipment", cur.lastrowid,
                  f"Equipment added: {name} x{quantity}")
            flash("Equipment added.", "success")
        else:
            db.execute(
                "UPDATE equipment SET name = ?, category = ?, quantity = ?,"
                " condition = ?, station_id = ?, location_note = ? WHERE id = ?",
                (name, category, quantity, condition, station_id, note, item["id"]))
            db.commit()
            audit("equipment.update", "equipment", item["id"],
                  f"Equipment updated: {name} x{quantity}")
            flash("Equipment updated.", "success")
        return redirect(url_for("equipment"))
    return render_template("equipment_form.html", item=item, stations=stations)


@app.route("/equipment/<int:item_id>/delete", methods=["POST"])
@login_required
@role_required(*CAN_MANAGE_EQUIPMENT)
def equipment_delete(item_id):
    db = get_db()
    item = db.execute("SELECT * FROM equipment WHERE id = ?", (item_id,)).fetchone()
    if item is None:
        abort(404)
    if not can_manage_station(current_user(), item["station_id"]):
        abort(403, description="That item belongs to another station.")
    db.execute("DELETE FROM equipment WHERE id = ?", (item_id,))
    db.commit()
    audit("equipment.delete", "equipment", item_id, f"Equipment deleted: {item['name']}")
    flash("Equipment deleted.", "success")
    return redirect(url_for("equipment"))


# ---------------------------------------------------------------- hydrants
@app.route("/hydrants")
@login_required
def hydrants():
    db = get_db()
    q = clean_str(request.args.get("q", ""), 100, required=False)
    status = request.args.get("status", "")
    station_id = clean_int(request.args.get("station", ""), None, 1)
    due_only = request.args.get("due") == "1"
    page, per_page, offset = pagination_params()
    query = ("SELECT hydrants.*, stations.name AS station_name FROM hydrants "
             "LEFT JOIN stations ON stations.id = hydrants.station_id WHERE 1=1")
    count_q = "SELECT COUNT(*) AS n FROM hydrants WHERE 1=1"
    params, cparams = [], []
    if q:
        query += " AND (hydrants.code LIKE ? OR hydrants.location LIKE ?)"
        count_q += " AND (code LIKE ? OR location LIKE ?)"
        params += [f"%{q}%"] * 2
        cparams += [f"%{q}%"] * 2
    if status in HYDRANT_STATUSES:
        query += " AND hydrants.status = ?"
        count_q += " AND status = ?"
        params.append(status)
        cparams.append(status)
    if station_id:
        query += " AND hydrants.station_id = ?"
        count_q += " AND station_id = ?"
        params.append(station_id)
        cparams.append(station_id)
    if due_only:
        query += " AND (hydrants.next_inspection <= date('now', '+30 days')"
        query += " OR hydrants.status != 'Operational')"
        count_q += (" AND (next_inspection <= date('now', '+30 days')"
                    " OR status != 'Operational')")
    total = db.execute(count_q, cparams).fetchone()["n"]
    rows = db.execute(query + " ORDER BY hydrants.code LIMIT ? OFFSET ?",
                      params + [per_page, offset]).fetchall()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    return render_template("hydrants.html", hydrants=rows, stations=stations,
                           filters={"q": q, "status": status,
                                    "station": station_id or "",
                                    "due": "1" if due_only else ""},
                           pagination=page_window(total, page, per_page))


@app.route("/hydrants/new", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_HYDRANTS)
def hydrant_new():
    return _hydrant_save(None)


@app.route("/hydrants/<int:hydrant_id>/edit", methods=["GET", "POST"])
@login_required
@role_required(*CAN_INSPECT_HYDRANT)
def hydrant_edit(hydrant_id):
    db = get_db()
    hydrant = db.execute("SELECT * FROM hydrants WHERE id = ?",
                         (hydrant_id,)).fetchone()
    if hydrant is None:
        abort(404)
    return _hydrant_save(hydrant)


def _hydrant_save(hydrant):
    db = get_db()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    if request.method == "POST":
        code = clean_str(request.form.get("code"), 20).upper()
        location = clean_str(request.form.get("location"), 200)
        status = request.form.get("status", "Operational")
        last_i = clean_date(request.form.get("last_inspection"))
        next_i = clean_date(request.form.get("next_inspection"))
        station_id = clean_int(request.form.get("station_id"), None, 1)
        notes = clean_str(request.form.get("notes"), 500, required=False)
        if not code or not location or status not in HYDRANT_STATUSES:
            flash("Code, location and a valid status are required.", "error")
            return render_template("hydrant_form.html", hydrant=hydrant,
                                   stations=stations)
        try:
            if hydrant is None:
                cur = db.execute(
                    "INSERT INTO hydrants (code, location, status, last_inspection,"
                    " next_inspection, station_id, notes) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (code, location, status, last_i or None, next_i or None,
                     station_id, notes))
                db.commit()
                audit("hydrant.create", "hydrant", cur.lastrowid,
                      f"Hydrant {code} added at {location}")
                flash("Hydrant added.", "success")
            else:
                db.execute(
                    "UPDATE hydrants SET code = ?, location = ?, status = ?,"
                    " last_inspection = ?, next_inspection = ?, station_id = ?,"
                    " notes = ? WHERE id = ?",
                    (code, location, status, last_i or None, next_i or None,
                     station_id, notes, hydrant["id"]))
                db.commit()
                audit("hydrant.update", "hydrant", hydrant["id"],
                      f"Hydrant {code} updated — status {status}")
                flash("Hydrant updated.", "success")
        except sqlite3.IntegrityError:
            flash("A hydrant with that code already exists.", "error")
            return render_template("hydrant_form.html", hydrant=hydrant,
                                   stations=stations)
        return redirect(url_for("hydrants"))
    return render_template("hydrant_form.html", hydrant=hydrant, stations=stations)


@app.route("/hydrants/<int:hydrant_id>/delete", methods=["POST"])
@login_required
@role_required(*CAN_MANAGE_HYDRANTS)
def hydrant_delete(hydrant_id):
    db = get_db()
    hydrant = db.execute("SELECT * FROM hydrants WHERE id = ?",
                         (hydrant_id,)).fetchone()
    if hydrant is None:
        abort(404)
    db.execute("DELETE FROM hydrants WHERE id = ?", (hydrant_id,))
    db.commit()
    audit("hydrant.delete", "hydrant", hydrant_id,
          f"Hydrant deleted: {hydrant['code']}")
    flash("Hydrant deleted.", "success")
    return redirect(url_for("hydrants"))


# ---------------------------------------------------------------- drills
@app.route("/drills")
@login_required
def drills():
    db = get_db()
    dtype = request.args.get("type", "")
    station_id = clean_int(request.args.get("station", ""), None, 1)
    outcome = request.args.get("outcome", "")
    upcoming = request.args.get("when", "")
    page, per_page, offset = pagination_params()
    query = ("SELECT drills.*, stations.name AS station_name FROM drills "
             "JOIN stations ON stations.id = drills.station_id WHERE 1=1")
    count_q = "SELECT COUNT(*) AS n FROM drills WHERE 1=1"
    params, cparams = [], []
    if dtype in DRILL_TYPES:
        query += " AND drills.drill_type = ?"
        count_q += " AND drill_type = ?"
        params.append(dtype)
        cparams.append(dtype)
    if station_id:
        query += " AND drills.station_id = ?"
        count_q += " AND station_id = ?"
        params.append(station_id)
        cparams.append(station_id)
    if outcome in ("Pass", "Needs Improvement", "Fail"):
        query += " AND drills.outcome = ?"
        count_q += " AND outcome = ?"
        params.append(outcome)
        cparams.append(outcome)
    if upcoming == "upcoming":
        query += " AND drills.drill_date >= date('now')"
        count_q += " AND drill_date >= date('now')"
    elif upcoming == "past":
        query += " AND drills.drill_date < date('now')"
        count_q += " AND drill_date < date('now')"
    total = db.execute(count_q, cparams).fetchone()["n"]
    rows = db.execute(query + " ORDER BY drills.drill_date DESC LIMIT ? OFFSET ?",
                      params + [per_page, offset]).fetchall()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    return render_template("drills.html", drills=rows, stations=stations,
                           filters={"type": dtype, "station": station_id or "",
                                    "outcome": outcome, "when": upcoming},
                           pagination=page_window(total, page, per_page))


@app.route("/drills/new", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_DRILLS)
def drill_new():
    return _drill_save(None)


@app.route("/drills/<int:drill_id>/edit", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_DRILLS)
def drill_edit(drill_id):
    db = get_db()
    drill = db.execute("SELECT * FROM drills WHERE id = ?", (drill_id,)).fetchone()
    if drill is None:
        abort(404)
    if not can_manage_station(current_user(), drill["station_id"]):
        abort(403, description="That drill belongs to another station.")
    return _drill_save(drill)


def _drill_save(drill):
    db = get_db()
    user = current_user()
    stations = db.execute("SELECT id, name FROM stations ORDER BY name").fetchall()
    if request.method == "POST":
        dtype = request.form.get("drill_type", "")
        drill_date = clean_date(request.form.get("drill_date"))
        station_id = clean_int(request.form.get("station_id"), None, 1)
        participants = clean_int(request.form.get("participants"), None, 0, 500)
        outcome = request.form.get("outcome", "") or None
        notes = clean_str(request.form.get("notes"), 500, required=False)
        if dtype not in DRILL_TYPES or not drill_date or not station_id \
                or participants is None \
                or (outcome and outcome not in ("Pass", "Needs Improvement", "Fail")):
            flash("Please fill in every field correctly.", "error")
            return render_template("drill_form.html", drill=drill, stations=stations)
        if not can_manage_station(user, station_id):
            abort(403, description="You can only schedule drills for your own station.")
        if drill is None:
            cur = db.execute(
                "INSERT INTO drills (drill_type, drill_date, station_id, participants,"
                " outcome, notes, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (dtype, drill_date, station_id, participants, outcome, notes,
                 user["id"]))
            db.commit()
            audit("drill.create", "drill", cur.lastrowid,
                  f"{dtype} scheduled {drill_date} ({participants} participants)")
            flash("Drill scheduled.", "success")
        else:
            db.execute(
                "UPDATE drills SET drill_type = ?, drill_date = ?, station_id = ?,"
                " participants = ?, outcome = ?, notes = ? WHERE id = ?",
                (dtype, drill_date, station_id, participants, outcome, notes,
                 drill["id"]))
            db.commit()
            audit("drill.update", "drill", drill["id"],
                  f"{dtype} on {drill_date} updated — outcome {outcome or 'pending'}")
            flash("Drill updated.", "success")
        return redirect(url_for("drills"))
    return render_template("drill_form.html", drill=drill, stations=stations)


@app.route("/drills/<int:drill_id>/delete", methods=["POST"])
@login_required
@role_required(*CAN_MANAGE_DRILLS)
def drill_delete(drill_id):
    db = get_db()
    drill = db.execute("SELECT * FROM drills WHERE id = ?", (drill_id,)).fetchone()
    if drill is None:
        abort(404)
    if not can_manage_station(current_user(), drill["station_id"]):
        abort(403, description="That drill belongs to another station.")
    db.execute("DELETE FROM drills WHERE id = ?", (drill_id,))
    db.commit()
    audit("drill.delete", "drill", drill_id,
          f"Drill deleted: {drill['drill_type']} on {drill['drill_date']}")
    flash("Drill deleted.", "success")
    return redirect(url_for("drills"))


# ---------------------------------------------------------------- analytics
@app.route("/analytics")
@login_required
def analytics():
    db = get_db()
    target = clean_int(get_setting("response_target_minutes", "10"), 10, 1) or 10
    by_type = db.execute(
        "SELECT incident_type, COUNT(*) AS n FROM incidents GROUP BY incident_type"
        " ORDER BY n DESC").fetchall()
    by_status = db.execute(
        "SELECT status, COUNT(*) AS n FROM incidents GROUP BY status").fetchall()
    by_severity = db.execute(
        "SELECT severity, COUNT(*) AS n FROM incidents GROUP BY severity"
        " ORDER BY CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3"
        " WHEN 'Medium' THEN 2 ELSE 1 END DESC").fetchall()
    avg_by_severity = db.execute(
        "SELECT severity,"
        " ROUND(AVG((julianday(on_scene_at) - julianday(reported_at)) * 1440), 1)"
        " AS avg_min, COUNT(*) AS n FROM incidents WHERE on_scene_at IS NOT NULL"
        " GROUP BY severity ORDER BY CASE severity WHEN 'Critical' THEN 4"
        " WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END DESC").fetchall()
    by_station = db.execute(
        "SELECT stations.name, COUNT(incidents.id) AS n,"
        " ROUND(AVG((julianday(incidents.on_scene_at) - julianday(incidents.reported_at)) * 1440), 1) AS avg_min"
        " FROM stations LEFT JOIN incidents ON incidents.station_id = stations.id"
        " GROUP BY stations.id ORDER BY n DESC").fetchall()
    by_month = db.execute(
        "SELECT strftime('%Y-%m', reported_at) AS month, COUNT(*) AS n"
        " FROM incidents GROUP BY month ORDER BY month DESC LIMIT 6").fetchall()
    on_target = db.execute(
        "SELECT COUNT(*) AS n FROM incidents WHERE on_scene_at IS NOT NULL"
        " AND (julianday(on_scene_at) - julianday(reported_at)) * 1440 <= ?",
        (target,)).fetchone()["n"]
    with_arrival = db.execute(
        "SELECT COUNT(*) AS n FROM incidents WHERE on_scene_at IS NOT NULL"
    ).fetchone()["n"]
    overall = db.execute(
        "SELECT ROUND(AVG((julianday(on_scene_at) - julianday(reported_at)) * 1440), 1) AS avg_min,"
        " ROUND(AVG((julianday(dispatched_at) - julianday(reported_at)) * 1440), 1) AS dispatch_min,"
        " ROUND(MIN((julianday(on_scene_at) - julianday(reported_at)) * 1440), 1) AS best,"
        " ROUND(MAX((julianday(on_scene_at) - julianday(reported_at)) * 1440), 1) AS worst"
        " FROM incidents WHERE on_scene_at IS NOT NULL").fetchone()
    return render_template(
        "analytics.html", target=target, overall=overall,
        on_target=on_target, with_arrival=with_arrival,
        chart_type=bar_chart_svg([(r["incident_type"], r["n"]) for r in by_type]),
        chart_status=bar_chart_svg(
            [(STATUS_LABELS[r["status"]], r["n"]) for r in by_status], color="#78350f"),
        chart_severity=bar_chart_svg(
            [(r["severity"], r["n"]) for r in by_severity], color="#b45309"),
        chart_response=bar_chart_svg(
            [(r["severity"], int(r["avg_min"] or 0)) for r in avg_by_severity],
            color="#dc2626", unit=" min"),
        chart_station=bar_chart_svg(
            [(r["name"].replace(" Fire Station", ""), r["n"]) for r in by_station],
            color="#1f2937"),
        chart_month=bar_chart_svg(
            [(r["month"], r["n"]) for r in reversed(by_month)], color="#92400e"),
        by_station=by_station, avg_by_severity=avg_by_severity)


# ---------------------------------------------------------------- reports
@app.route("/reports")
@login_required
def reports():
    db = get_db()
    summary = db.execute(
        "SELECT (SELECT COUNT(*) FROM incidents) AS incidents,"
        " (SELECT COUNT(*) FROM incidents WHERE status = 'completed') AS completed,"
        " (SELECT COUNT(*) FROM trucks) AS trucks,"
        " (SELECT COUNT(*) FROM users WHERE role = 'firefighter') AS crew,"
        " (SELECT COUNT(*) FROM hydrants WHERE status != 'Operational') AS hydrant_faults,"
        " (SELECT COUNT(*) FROM drills WHERE drill_date >= date('now')) AS drills_upcoming"
    ).fetchone()
    return render_template("reports.html", summary=summary)


def _pdf_response(pdf_bytes, filename):
    return send_file(BytesIO(pdf_bytes), mimetype="application/pdf",
                     as_attachment=True, download_name=filename)


def _latin1(text):
    """Map text to what fpdf2's core (latin-1) fonts can render."""
    table = {"—": "-", "–": "-", "‘": "'", "’": "'", "“": '"', "”": '"',
             "•": "-", "→": "->", "←": "<-", "…": "...", "’": "'"}
    out = str(text)
    for k, v in table.items():
        out = out.replace(k, v)
    return out.encode("latin-1", "replace").decode("latin-1")


def _make_pdf(title, subtitle, headers, rows):
    """Simple table PDF via fpdf2 — all data comes from the live database."""
    from fpdf import FPDF

    title, subtitle = _latin1(title), _latin1(subtitle)
    headers = [_latin1(h) for h in headers]
    rows = [[_latin1(c) for c in row] for row in rows]

    class ReportPDF(FPDF):
        def header(self):
            self.set_font("Helvetica", "B", 14)
            self.cell(0, 8, "Fire Station Management System", new_x="LMARGIN", new_y="NEXT")
            self.set_font("Helvetica", "", 10)
            self.set_text_color(120, 120, 120)
            self.cell(0, 6, title, new_x="LMARGIN", new_y="NEXT")
            self.cell(0, 6, subtitle, new_x="LMARGIN", new_y="NEXT")
            self.set_text_color(0, 0, 0)
            self.ln(4)

        def footer(self):
            self.set_y(-15)
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(120, 120, 120)
            self.cell(0, 10, f"Page {self.page_no()}/{{nb}}  |  Generated "
                     f"{datetime.now().strftime('%Y-%m-%d %H:%M')}", align="C")

    pdf = ReportPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()
    col_w = 190 / max(1, len(headers))
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(31, 41, 55)
    pdf.set_text_color(255, 255, 255)
    for h in headers:
        pdf.cell(col_w, 8, str(h)[:28], border=1, fill=True)
    pdf.ln()
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(0, 0, 0)
    fill = False
    for row in rows:
        if fill:
            pdf.set_fill_color(245, 245, 245)
        else:
            pdf.set_fill_color(255, 255, 255)
        for cell in row:
            pdf.cell(col_w, 7, str(cell)[:28], border=1, fill=True)
        pdf.ln()
        fill = not fill
    if not rows:
        pdf.cell(0, 10, "No records found.", new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


@app.route("/reports/incidents.pdf")
@login_required
@role_required(*CAN_EXPORT_REPORTS)
def report_incidents_pdf():
    db = get_db()
    rows = db.execute(
        "SELECT incidents.id, incidents.incident_type, incidents.severity,"
        " incidents.status, incidents.location,"
        " strftime('%Y-%m-%d %H:%M', incidents.reported_at) AS reported,"
        " stations.name AS station FROM incidents "
        "LEFT JOIN stations ON stations.id = incidents.station_id "
        "ORDER BY incidents.reported_at DESC").fetchall()
    data = [[r["id"], r["incident_type"], r["severity"],
             STATUS_LABELS[r["status"]], r["location"], r["reported"],
             (r["station"] or "-").replace(" Fire Station", "")]
            for r in rows]
    audit("report.export", "report", None, "Incident register PDF exported")
    return _pdf_response(
        _make_pdf("Incident Register", f"{len(data)} incidents on record",
                  ["ID", "Type", "Severity", "Status", "Location", "Reported", "Station"],
                  data),
        "incident-register.pdf")


@app.route("/reports/monthly.pdf")
@login_required
@role_required(*CAN_EXPORT_REPORTS)
def report_monthly_pdf():
    db = get_db()
    month = datetime.now().strftime("%Y-%m")
    rows = db.execute(
        "SELECT incidents.id, incidents.incident_type, incidents.severity,"
        " incidents.status, incidents.location,"
        " ROUND((julianday(incidents.on_scene_at) - julianday(incidents.reported_at)) * 1440, 1) AS response_min"
        " FROM incidents WHERE strftime('%Y-%m', reported_at) = ?"
        " ORDER BY reported_at DESC", (month,)).fetchall()
    data = [[r["id"], r["incident_type"], r["severity"],
             STATUS_LABELS[r["status"]], r["location"],
             f"{r['response_min']} min" if r["response_min"] is not None else "-"]
            for r in rows]
    audit("report.export", "report", None, f"Monthly report PDF exported ({month})")
    return _pdf_response(
        _make_pdf(f"Monthly Report — {month}", f"{len(data)} incidents this month",
                  ["ID", "Type", "Severity", "Status", "Location", "Response"],
                  data),
        f"monthly-report-{month}.pdf")


@app.route("/reports/inventory.pdf")
@login_required
@role_required(*CAN_EXPORT_REPORTS)
def report_inventory_pdf():
    db = get_db()
    rows = db.execute(
        "SELECT equipment.name, equipment.category, equipment.quantity,"
        " equipment.condition, stations.name AS station FROM equipment "
        "JOIN stations ON stations.id = equipment.station_id ORDER BY stations.name, equipment.name"
    ).fetchall()
    data = [[r["name"], r["category"], r["quantity"], r["condition"],
             r["station"].replace(" Fire Station", "")] for r in rows]
    audit("report.export", "report", None, "Equipment inventory PDF exported")
    return _pdf_response(
        _make_pdf("Equipment Inventory", f"{len(data)} items across all stations",
                  ["Item", "Category", "Qty", "Condition", "Station"], data),
        "equipment-inventory.pdf")


@app.route("/incidents/<int:incident_id>.pdf")
@login_required
@role_required(*CAN_EXPORT_REPORTS)
def incident_pdf(incident_id):
    db = get_db()
    inc = db.execute(
        "SELECT incidents.*, stations.name AS station_name, trucks.call_sign"
        " FROM incidents LEFT JOIN stations ON stations.id = incidents.station_id"
        " LEFT JOIN trucks ON trucks.id = incidents.truck_id WHERE incidents.id = ?",
        (incident_id,)).fetchone()
    if inc is None:
        abort(404)
    rows = [
        ["Incident ID", f"#{inc['id']}"],
        ["Type", inc["incident_type"]],
        ["Severity", inc["severity"]],
        ["Status", STATUS_LABELS[inc["status"]]],
        ["Caller", f"{inc['caller_name']} ({inc['caller_phone']})"],
        ["Location", inc["location"]],
        ["Station", inc["station_name"] or "-"],
        ["Truck", inc["call_sign"] or "-"],
        ["Reported", inc["reported_at"]],
        ["Dispatched", inc["dispatched_at"] or "-"],
        ["On scene", inc["on_scene_at"] or "-"],
        ["Contained", inc["contained_at"] or "-"],
        ["Completed", inc["completed_at"] or "-"],
        ["Description", inc["description"] or "-"],
    ]
    audit("report.export", "incident", incident_id,
          f"Incident #{incident_id} PDF exported")
    return _pdf_response(
        _make_pdf(f"Incident Report #{inc['id']}",
                  f"{inc['incident_type']} — {inc['location']}",
                  ["Field", "Detail"], rows),
        f"incident-{incident_id}.pdf")


# ---------------------------------------------------------------- search
@app.route("/search")
@login_required
def search():
    db = get_db()
    q = clean_str(request.args.get("q", ""), 100, required=False)
    results = {"incidents": [], "stations": [], "trucks": [],
               "people": [], "equipment": [], "hydrants": []}
    if q:
        like = f"%{q}%"
        results["incidents"] = db.execute(
            "SELECT incidents.*, stations.name AS station_name FROM incidents "
            "LEFT JOIN stations ON stations.id = incidents.station_id "
            "WHERE incidents.location LIKE ? OR incidents.caller_name LIKE ?"
            " OR incidents.description LIKE ? ORDER BY reported_at DESC LIMIT 10",
            (like, like, like)).fetchall()
        results["stations"] = db.execute(
            "SELECT * FROM stations WHERE name LIKE ? OR area LIKE ? OR address LIKE ?"
            " LIMIT 10", (like, like, like)).fetchall()
        results["trucks"] = db.execute(
            "SELECT trucks.*, stations.name AS station_name FROM trucks "
            "JOIN stations ON stations.id = trucks.station_id "
            "WHERE call_sign LIKE ? OR notes LIKE ? LIMIT 10", (like, like)).fetchall()
        results["people"] = db.execute(
            "SELECT users.*, stations.name AS station_name FROM users "
            "LEFT JOIN stations ON stations.id = users.station_id "
            "WHERE users.name LIKE ? OR users.email LIKE ? LIMIT 10",
            (like, like)).fetchall()
        results["equipment"] = db.execute(
            "SELECT equipment.*, stations.name AS station_name FROM equipment "
            "JOIN stations ON stations.id = equipment.station_id "
            "WHERE equipment.name LIKE ? LIMIT 10", (like,)).fetchall()
        results["hydrants"] = db.execute(
            "SELECT hydrants.*, stations.name AS station_name FROM hydrants "
            "LEFT JOIN stations ON stations.id = hydrants.station_id "
            "WHERE hydrants.code LIKE ? OR hydrants.location LIKE ? LIMIT 10",
            (like, like)).fetchall()
    total = sum(len(v) for v in results.values())
    return render_template("search.html", q=q, results=results, total=total)


# ---------------------------------------------------------------- notifications
@app.route("/notifications")
@login_required
def notifications():
    db = get_db()
    user = current_user()
    page, per_page, offset = pagination_params()
    total = db.execute("SELECT COUNT(*) AS n FROM notifications WHERE user_id = ?",
                       (user["id"],)).fetchone()["n"]
    rows = db.execute(
        "SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC"
        " LIMIT ? OFFSET ?", (user["id"], per_page, offset)).fetchall()
    return render_template("notifications.html", notes=rows,
                           pagination=page_window(total, page, per_page))


@app.route("/notifications/<int:note_id>/read", methods=["POST"])
@login_required
def notification_read(note_id):
    db = get_db()
    db.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?",
               (note_id, current_user()["id"]))
    db.commit()
    return redirect(request.referrer or url_for("notifications"))


@app.route("/notifications/read-all", methods=["POST"])
@login_required
def notifications_read_all():
    db = get_db()
    db.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?",
               (current_user()["id"],))
    db.commit()
    flash("All notifications marked as read.", "success")
    return redirect(url_for("notifications"))


# ---------------------------------------------------------------- audit log
@app.route("/audit-log")
@login_required
@role_required(*CAN_VIEW_AUDIT)
def audit_log():
    db = get_db()
    q = clean_str(request.args.get("q", ""), 100, required=False)
    action = request.args.get("action", "")
    page, per_page, offset = pagination_params()
    query = "SELECT * FROM audit_log WHERE 1=1"
    count_q = "SELECT COUNT(*) AS n FROM audit_log WHERE 1=1"
    params, cparams = [], []
    if q:
        query += " AND (user_name LIKE ? OR details LIKE ? OR action LIKE ?)"
        count_q += " AND (user_name LIKE ? OR details LIKE ? OR action LIKE ?)"
        params += [f"%{q}%"] * 3
        cparams += [f"%{q}%"] * 3
    if action:
        query += " AND action LIKE ?"
        count_q += " AND action LIKE ?"
        params.append(f"{action}%")
        cparams.append(f"{action}%")
    total = db.execute(count_q, cparams).fetchone()["n"]
    rows = db.execute(query + " ORDER BY created_at DESC LIMIT ? OFFSET ?",
                      params + [per_page, offset]).fetchall()
    actions = db.execute(
        "SELECT DISTINCT substr(action, 1, instr(action || '.', '.') - 1) AS a"
        " FROM audit_log ORDER BY a").fetchall()
    return render_template("audit_log.html", entries=rows,
                           filters={"q": q, "action": action},
                           actions=[r["a"] for r in actions],
                           pagination=page_window(total, page, per_page))


# ---------------------------------------------------------------- profile
@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db = get_db()
    user = current_user()
    if request.method == "POST":
        form_type = request.form.get("form_type", "")
        if form_type == "details":
            name = clean_str(request.form.get("name"), 80)
            phone = clean_phone(request.form.get("phone"))
            if not name:
                flash("Name is required.", "error")
            else:
                db.execute("UPDATE users SET name = ?, phone = ? WHERE id = ?",
                           (name, phone, user["id"]))
                db.commit()
                audit("profile.update", "user", user["id"], "Profile details updated")
                flash("Profile updated.", "success")
        elif form_type == "password":
            current = request.form.get("current_password", "")
            new = request.form.get("new_password", "")
            confirm = request.form.get("confirm_password", "")
            if not check_password_hash(user["password_hash"], current):
                flash("Your current password is wrong.", "error")
            elif len(new) < 8:
                flash("The new password needs at least 8 characters.", "error")
            elif new != confirm:
                flash("The new passwords do not match.", "error")
            else:
                db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                           (generate_password_hash(new), user["id"]))
                db.commit()
                audit("profile.password", "user", user["id"], "Password changed")
                flash("Password changed.", "success")
        return redirect(url_for("profile"))
    station = None
    if user["station_id"]:
        station = db.execute("SELECT name FROM stations WHERE id = ?",
                             (user["station_id"],)).fetchone()
    return render_template("profile.html", station=station)


# ---------------------------------------------------------------- settings
@app.route("/settings", methods=["GET", "POST"])
@login_required
@role_required(*CAN_MANAGE_SETTINGS)
def settings():
    db = get_db()
    if request.method == "POST":
        dept = clean_str(request.form.get("department_name"), 100)
        city = clean_str(request.form.get("city"), 60)
        emergency = clean_str(request.form.get("emergency_number"), 10)
        target = clean_int(request.form.get("response_target_minutes"), None, 1, 120)
        per_page = clean_int(request.form.get("items_per_page"), None, 5, 50)
        reminder = clean_int(request.form.get("maintenance_reminder_days"), None, 1, 180)
        errors = []
        if not dept:
            errors.append("Department name is required.")
        if not city:
            errors.append("City is required.")
        if not emergency or not re.match(r"^[\d+]+$", emergency):
            errors.append("Emergency number must be digits only.")
        if target is None:
            errors.append("Response target must be 1–120 minutes.")
        if per_page is None:
            errors.append("Items per page must be 5–50.")
        if reminder is None:
            errors.append("Maintenance reminder must be 1–180 days.")
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            for key, value in [("department_name", dept), ("city", city),
                               ("emergency_number", emergency),
                               ("response_target_minutes", str(target)),
                               ("items_per_page", str(per_page)),
                               ("maintenance_reminder_days", str(reminder))]:
                db.execute("INSERT INTO settings (key, value) VALUES (?, ?)"
                           " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                           (key, value))
            db.commit()
            audit("settings.update", "settings", None, "System configuration updated")
            flash("Settings saved.", "success")
        return redirect(url_for("settings"))
    rows = {r["key"]: r["value"] for r in db.execute("SELECT key, value FROM settings")}
    return render_template("settings.html", settings=rows)


@app.route("/users")
@login_required
@role_required(*CAN_MANAGE_USERS)
def users():
    # Account management lives on the personnel roster — redirect there.
    return redirect(url_for("personnel"))


if __name__ == "__main__":
    init_db()
    if app.config["SECRET_KEY"] == "fire-station-dev-key-change-me":
        print("WARNING: using the development SECRET_KEY — set FIRE_STATION_SECRET_KEY "
              "in production.")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5006)), debug=False)
