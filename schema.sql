-- Fire Station Management System — database schema
-- Stack: Flask + SQLite (plain sqlite3) + Jinja + vanilla CSS
-- Run with:  python3 seed.py        (creates fire_station.db from this file)
-- Every foreign key carries an ON DELETE action; PRAGMA foreign_keys = ON
-- is set on every connection in app.py.

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 2 AND 80),
    email         TEXT NOT NULL UNIQUE CHECK (email LIKE '%@%.%'),
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('super_admin', 'admin', 'station_chief',
                                                'firefighter', 'dispatcher', 'inspector')),
    station_id    INTEGER REFERENCES stations(id) ON DELETE SET NULL,
    rank          TEXT CHECK (rank IS NULL OR rank IN ('Chief', 'Captain', 'Lieutenant',
                                                       'Engineer', 'Firefighter',
                                                       'Probationary Firefighter', 'Inspector')),
    shift         TEXT CHECK (shift IS NULL OR shift IN ('A', 'B', 'C', 'Day')),
    phone         TEXT,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'on_leave', 'inactive')),
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS stations (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE,
    address    TEXT NOT NULL,
    area       TEXT NOT NULL,                       -- coverage area / neighbourhood
    city       TEXT NOT NULL DEFAULT 'Lahore',
    phone      TEXT,
    chief_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS trucks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    call_sign       TEXT NOT NULL UNIQUE,          -- e.g. "Engine 1"
    vehicle_type    TEXT NOT NULL CHECK (vehicle_type IN ('Engine', 'Ladder', 'Rescue',
                                                          'Tanker', 'Ambulance', 'Command')),
    station_id      INTEGER NOT NULL REFERENCES stations(id) ON DELETE CASCADE,
    status          TEXT NOT NULL DEFAULT 'available'
                    CHECK (status IN ('available', 'on_call', 'maintenance', 'out_of_service')),
    last_service    TEXT,                          -- date
    next_service_due TEXT,                         -- date
    mileage_km      INTEGER NOT NULL DEFAULT 0 CHECK (mileage_km >= 0),
    notes           TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS maintenance (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    truck_id     INTEGER NOT NULL REFERENCES trucks(id) ON DELETE CASCADE,
    service_date TEXT NOT NULL,
    service_type TEXT NOT NULL CHECK (service_type IN ('Routine service', 'Repair',
                                                       'Inspection', 'Tyres', 'Pump test', 'Other')),
    description  TEXT NOT NULL,
    cost_pkr     INTEGER NOT NULL DEFAULT 0 CHECK (cost_pkr >= 0),
    performed_by TEXT,
    next_due     TEXT,
    created_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at   TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS incidents (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_name     TEXT NOT NULL,
    caller_phone    TEXT NOT NULL,
    location        TEXT NOT NULL,
    incident_type   TEXT NOT NULL CHECK (incident_type IN ('Fire', 'Rescue', 'Accident',
                                                           'Hazmat', 'Medical', 'Other')),
    severity        TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    status          TEXT NOT NULL DEFAULT 'reported'
                    CHECK (status IN ('reported', 'dispatched', 'on_scene',
                                      'contained', 'completed')),
    description     TEXT,
    station_id      INTEGER REFERENCES stations(id) ON DELETE SET NULL,
    truck_id        INTEGER REFERENCES trucks(id) ON DELETE SET NULL,
    reported_by     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reported_at     TEXT NOT NULL DEFAULT (datetime('now')),
    dispatched_at   TEXT,
    on_scene_at     TEXT,
    contained_at    TEXT,
    completed_at    TEXT
);

CREATE TABLE IF NOT EXISTS equipment (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    category    TEXT NOT NULL CHECK (category IN ('Hose', 'Breathing Apparatus', 'Ladder',
                                                  'Rescue Tool', 'Protective Gear',
                                                  'Medical', 'Communications', 'Other')),
    quantity    INTEGER NOT NULL DEFAULT 0 CHECK (quantity >= 0),
    condition   TEXT NOT NULL DEFAULT 'Good'
                CHECK (condition IN ('New', 'Good', 'Fair', 'Needs Repair', 'Out of Service')),
    station_id  INTEGER NOT NULL REFERENCES stations(id) ON DELETE CASCADE,
    location_note TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS hydrants (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    code            TEXT NOT NULL UNIQUE,          -- e.g. "HYD-101"
    location        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'Operational'
                    CHECK (status IN ('Operational', 'Low Pressure', 'Damaged', 'Out of Service')),
    last_inspection TEXT,
    next_inspection TEXT,
    station_id      INTEGER REFERENCES stations(id) ON DELETE SET NULL,
    notes           TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS drills (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    drill_type   TEXT NOT NULL CHECK (drill_type IN ('Fire Drill', 'Rescue Drill',
                                                     'Hazmat Drill', 'First Aid',
                                                     'Ladder Training', 'Pump Training',
                                                     'Evacuation Drill', 'Other')),
    drill_date   TEXT NOT NULL,
    station_id   INTEGER NOT NULL REFERENCES stations(id) ON DELETE CASCADE,
    participants INTEGER NOT NULL DEFAULT 0 CHECK (participants >= 0),
    outcome      TEXT CHECK (outcome IS NULL OR outcome IN ('Pass', 'Needs Improvement', 'Fail')),
    notes        TEXT,
    created_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at   TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS attachments (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id   INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    stored_name   TEXT NOT NULL UNIQUE,
    original_name TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL,
    uploaded_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS notifications (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
    title      TEXT NOT NULL,
    message    TEXT NOT NULL,
    link       TEXT,
    is_read    INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    user_name   TEXT,
    action      TEXT NOT NULL,                     -- e.g. "login", "incident.create"
    entity_type TEXT,
    entity_id   INTEGER,
    details     TEXT,
    ip_address  TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Indexes for the list pages (filtered / sorted queries)
CREATE INDEX IF NOT EXISTS idx_incidents_status   ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_reported ON incidents(reported_at);
CREATE INDEX IF NOT EXISTS idx_incidents_station  ON incidents(station_id);
CREATE INDEX IF NOT EXISTS idx_trucks_station     ON trucks(station_id);
CREATE INDEX IF NOT EXISTS idx_trucks_status      ON trucks(status);
CREATE INDEX IF NOT EXISTS idx_equipment_station  ON equipment(station_id);
CREATE INDEX IF NOT EXISTS idx_hydrants_status    ON hydrants(status);
CREATE INDEX IF NOT EXISTS idx_audit_created      ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_notif_user         ON notifications(user_id, is_read);
