"""
Seed the Fire Station Management System database with demo data.

Run:  python3 seed.py
- Creates fire_station.db from schema.sql (deletes any existing one).
- One demo user per role (see README for the full login table).
- 3 stations, 6 trucks, 8 maintenance records, 14 incidents across all
  five dispatch statuses, 12 equipment items, 10 hydrants, 8 drills,
  notifications and audit entries so every page has real data.
"""
import os
import sqlite3
from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "fire_station.db")


def ts(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def seed():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    db = sqlite3.connect(DB_PATH)
    db.execute("PRAGMA foreign_keys = ON")
    with open(os.path.join(BASE_DIR, "schema.sql")) as f:
        db.executescript(f.read())

    # ---------------------------------------------------------------- users
    # (name, email, password, role, rank, shift, phone, station name or None)
    users = [
        ("System Administrator", "admin@firestation.local", "admin123",
         "super_admin", None, None, "0300-1111111", None),
        ("Ayesha Khan", "ops@firestation.local", "student123",
         "admin", None, None, "0300-2222222", None),
        ("Ayesha Fatima", "chief@firestation.local", "student123",
         "station_chief", "Chief", "Day", "0300-3333333", "Central Fire Station"),
        ("Bilal Ahmed", "firefighter@firestation.local", "student123",
         "firefighter", "Firefighter", "A", "0300-4444444", "Central Fire Station"),
        ("Hira Fatima", "dispatcher@firestation.local", "student123",
         "dispatcher", None, "B", "0300-5555555", "Central Fire Station"),
        ("Danish Ali", "inspector@firestation.local", "student123",
         "inspector", "Inspector", "Day", "0300-6666666", None),
        # Extra crew members (firefighters on the roster)
        ("Usman Tariq", "usman@firestation.local", "student123",
         "firefighter", "Captain", "A", "0300-7777777", "Central Fire Station"),
        ("Sana Mirza", "sana@firestation.local", "student123",
         "firefighter", "Lieutenant", "B", "0300-8888888", "North Fire Station"),
        ("Omar Raza", "omar@firestation.local", "student123",
         "firefighter", "Engineer", "A", "0300-9999999", "North Fire Station"),
        ("Mahnoor Asif", "mahnoor@firestation.local", "student123",
         "firefighter", "Firefighter", "C", "0301-1010101", "South Fire Station"),
        ("Hassan Iqbal", "hassan@firestation.local", "student123",
         "firefighter", "Probationary Firefighter", "C", "0301-2020202", "South Fire Station"),
        ("Zainab Noor", "zainab@firestation.local", "student123",
         "firefighter", "Firefighter", "B", "0301-3030303", "Central Fire Station"),
    ]
    for name, email, password, role, rank, shift, phone, _st in users:
        db.execute(
            "INSERT INTO users (name, email, password_hash, role, rank, shift, phone)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (name, email, generate_password_hash(password), role, rank, shift, phone),
        )
    db.commit()
    user_id = {r[1]: r[0] for r in db.execute("SELECT id, email FROM users")}

    # ------------------------------------------------------------- stations
    stations = [
        ("Central Fire Station", "12 Mall Road, Lahore", "Mall Road / Anarkali / Gulberg",
         "Lahore", "042-99210001"),
        ("North Fire Station", "45 GT Road, Lahore", "GT Road / Shahdara / Baghbanpura",
         "Lahore", "042-99210002"),
        ("South Fire Station", "8 Ferozepur Road, Lahore", "Ferozepur Road / Model Town / Township",
         "Lahore", "042-99210003"),
    ]
    for name, address, area, city, phone in stations:
        db.execute(
            "INSERT INTO stations (name, address, area, city, phone) VALUES (?, ?, ?, ?, ?)",
            (name, address, area, city, phone),
        )
    db.commit()
    st_id = {r[1]: r[0] for r in db.execute("SELECT id, name FROM stations")}
    # Ayesha Fatima is chief of Central
    db.execute("UPDATE stations SET chief_id = ? WHERE name = 'Central Fire Station'",
               (user_id["chief@firestation.local"],))
    # Assign crew to stations
    station_of = {
        "chief@firestation.local": "Central Fire Station",
        "firefighter@firestation.local": "Central Fire Station",
        "dispatcher@firestation.local": "Central Fire Station",
        "usman@firestation.local": "Central Fire Station",
        "zainab@firestation.local": "Central Fire Station",
        "sana@firestation.local": "North Fire Station",
        "omar@firestation.local": "North Fire Station",
        "mahnoor@firestation.local": "South Fire Station",
        "hassan@firestation.local": "South Fire Station",
    }
    for email, sname in station_of.items():
        db.execute("UPDATE users SET station_id = ? WHERE email = ?",
                   (st_id[sname], email))
    db.commit()

    # --------------------------------------------------------------- trucks
    trucks = [
        ("Engine 1", "Engine", "Central Fire Station", "available", "2026-11-15", "2027-02-15", 48210, "Primary pumper, 2000 L/min pump"),
        ("Ladder 1", "Ladder", "Central Fire Station", "available", "2026-10-20", "2027-01-20", 39150, "30 m aerial ladder"),
        ("Rescue 2", "Rescue", "North Fire Station", "available", "2026-11-28", "2027-02-28", 27400, "Hydraulic rescue tools on board"),
        ("Tanker 3", "Tanker", "South Fire Station", "available", "2026-09-30", "2026-12-30", 61200, "9000 L water tanker"),
        ("Engine 4", "Engine", "South Fire Station", "maintenance", "2026-12-01", "2026-12-20", 55800, "In workshop — pump seal replacement"),
        ("Command 1", "Command", "Central Fire Station", "available", "2026-11-10", "2027-05-10", 19800, "Incident command vehicle"),
    ]
    for call_sign, vtype, sname, status, last_s, next_s, mileage, notes in trucks:
        db.execute(
            "INSERT INTO trucks (call_sign, vehicle_type, station_id, status,"
            " last_service, next_service_due, mileage_km, notes)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (call_sign, vtype, st_id[sname], status, last_s, next_s, mileage, notes),
        )
    db.commit()
    truck_id = {r[1]: r[0] for r in db.execute("SELECT id, call_sign FROM trucks")}

    # ----------------------------------------------------------- maintenance
    maintenance = [
        ("Engine 1", "2026-11-15", "Routine service", "Engine oil, filters, pump test — all OK", 45000, "City Motors Workshop", "2027-02-15"),
        ("Ladder 1", "2026-10-20", "Inspection", "Annual ladder certification passed", 25000, "City Motors Workshop", "2027-01-20"),
        ("Rescue 2", "2026-11-28", "Routine service", "Brake pads replaced, hydraulics checked", 38000, "City Motors Workshop", "2027-02-28"),
        ("Tanker 3", "2026-09-30", "Pump test", "Tank integrity test passed, valves greased", 18000, "City Motors Workshop", "2026-12-30"),
        ("Engine 4", "2026-12-01", "Repair", "Pump seal leaking — seal ordered, fitting in progress", 62000, "City Motors Workshop", "2026-12-20"),
        ("Command 1", "2026-11-10", "Routine service", "Full service, radio system upgraded", 30000, "City Motors Workshop", "2027-05-10"),
        ("Engine 1", "2026-08-15", "Tyres", "Front tyres replaced (2)", 54000, "City Motors Workshop", "2027-02-15"),
        ("Ladder 1", "2026-07-02", "Repair", "Hydraulic hose replaced on aerial", 47000, "City Motors Workshop", "2027-01-20"),
    ]
    for call_sign, date, stype, desc, cost, by, nxt in maintenance:
        db.execute(
            "INSERT INTO maintenance (truck_id, service_date, service_type, description,"
            " cost_pkr, performed_by, next_due, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (truck_id[call_sign], date, stype, desc, cost, by, nxt,
             user_id["admin@firestation.local"]),
        )
    db.commit()

    # ------------------------------------------------------------ incidents
    # (caller, phone, location, type, severity, status, description,
    #  station, truck, minutes_ago_reported, dispatch_min, arrival_min,
    #  contain_min, complete_min)
    now = datetime.now()
    incidents = [
        ("Ahmed Raza", "0321-5550142", "14-B Gulberg III, Lahore", "Fire", "High",
         "completed", "Kitchen fire in a ground-floor flat; stove left on. No injuries.",
         "Central Fire Station", "Engine 1", 4320, 4, 11, 38, 95),
        ("Fatima Noor", "0333-7782019", "Main Boulevard, Gulberg, Lahore", "Accident", "Critical",
         "completed", "Two-car collision at the traffic signal; one driver trapped.",
         "Central Fire Station", "Rescue 2", 3800, 3, 9, 52, 130),
        ("Shopkeeper — Imran", "0300-9123456", "Liberty Market, Lahore", "Fire", "Medium",
         "completed", "Small electrical fire in a clothing shop; extinguished before spread.",
         "Central Fire Station", "Engine 1", 2900, 6, 15, 41, 80),
        ("Bilal Hussain", "0345-6677889", "Ferozepur Road near Kalma Chowk", "Accident", "High",
         "completed", "Motorcycle vs rickshaw; rider with leg injury, shifted to hospital.",
         "South Fire Station", "Tanker 3", 2100, 5, 14, 48, 105),
        ("Ayesha Siddiqui", "0322-4455667", "Model Town, Block C, Lahore", "Rescue", "Medium",
         "completed", "Child locked inside a car; door opened without damage.",
         "South Fire Station", "Engine 4", 1500, 7, 18, 30, 55),
        ("Chaudhry Nadeem", "0301-2233445", "GT Road, Shahdara", "Fire", "Critical",
         "contained", "Warehouse fire — paper stock. Two engines on site, fire contained.",
         "North Fire Station", "Rescue 2", 320, 4, 12, 95, None),
        ("Sana Malik", "0332-9988776", "Anarkali Bazaar, Lahore", "Fire", "High",
         "on_scene", "Smoke reported from a restaurant kitchen exhaust.",
         "Central Fire Station", "Engine 1", 45, 3, 10, None, None),
        ("Usman Ghani", "0341-1122334", "DHA Phase 5, Lahore", "Rescue", "Low",
         "dispatched", "Cat stuck on a third-floor ledge; owner unable to reach.",
         "Central Fire Station", "Ladder 1", 18, 2, None, None, None),
        ("Hassan Javed", "0300-5566778", "Johar Town, Block F", "Hazmat", "Medium",
         "dispatched", "Gas smell reported in a residential street; leak suspected.",
         "South Fire Station", "Engine 4", 12, 3, None, None, None),
        ("Rabia Akhtar", "0323-3344556", "Shalimar Link Road", "Accident", "Medium",
         "reported", "Minor collision, no injuries; caller reports fuel leaking.",
         "North Fire Station", None, 6, None, None, None, None),
        ("Khalid Mehmood", "0312-7788990", "Cantt, Lahore", "Medical", "High",
         "reported", "Elderly man collapsed at a park; bystanders doing CPR.",
         "Central Fire Station", None, 3, None, None, None, None),
        ("Zoya Ali", "0334-5566778", "Walled City, Delhi Gate", "Fire", "Low",
         "reported", "Burning rubbish pile near a house; smoke entering windows.",
         "Central Fire Station", None, 1, None, None, None, None),
    ]
    for (caller, phone, loc, itype, sev, status, desc, sname, tname,
         mins_ago, d_min, a_min, c_min, f_min) in incidents:
        reported = now - timedelta(minutes=mins_ago)
        row = {
            "caller_name": caller, "caller_phone": phone, "location": loc,
            "incident_type": itype, "severity": sev, "status": status,
            "description": desc,
            "station_id": st_id[sname] if sname else None,
            "truck_id": truck_id[tname] if tname else None,
            "reported_by": user_id["dispatcher@firestation.local"],
            "reported_at": ts(reported),
            "dispatched_at": ts(reported + timedelta(minutes=d_min)) if d_min is not None else None,
            "on_scene_at": ts(reported + timedelta(minutes=a_min)) if a_min is not None else None,
            "contained_at": ts(reported + timedelta(minutes=c_min)) if c_min is not None else None,
            "completed_at": ts(reported + timedelta(minutes=f_min)) if f_min is not None else None,
        }
        db.execute(
            "INSERT INTO incidents (caller_name, caller_phone, location, incident_type,"
            " severity, status, description, station_id, truck_id, reported_by,"
            " reported_at, dispatched_at, on_scene_at, contained_at, completed_at)"
            " VALUES (:caller_name, :caller_phone, :location, :incident_type, :severity,"
            " :status, :description, :station_id, :truck_id, :reported_by, :reported_at,"
            " :dispatched_at, :on_scene_at, :contained_at, :completed_at)", row)
    db.commit()
    incident_ids = [r[0] for r in db.execute("SELECT id FROM incidents ORDER BY id")]

    # ------------------------------------------------------------ equipment
    equipment = [
        ("Attack Hose 45mm (30m)", "Hose", 24, "Good", "Central Fire Station", "Hose bay A"),
        ("Breathing Apparatus Set", "Breathing Apparatus", 10, "Good", "Central Fire Station", "BA room"),
        ("Extension Ladder 10m", "Ladder", 6, "Good", "Central Fire Station", "Apparatus bay"),
        ("Hydraulic Cutter (Jaws of Life)", "Rescue Tool", 2, "Good", "North Fire Station", "Rescue 2 locker"),
        ("Turnout Coat + Trousers", "Protective Gear", 30, "Good", "Central Fire Station", "Kit room"),
        ("Fire Helmet", "Protective Gear", 30, "New", "Central Fire Station", "Kit room"),
        ("First Aid Kit", "Medical", 12, "Good", "South Fire Station", "Medical cabinet"),
        ("Portable Radio (VHF)", "Communications", 14, "Good", "Central Fire Station", "Comms room"),
        ("Thermal Imaging Camera", "Rescue Tool", 3, "Fair", "Central Fire Station", "Command 1"),
        ("Foam Concentrate 20L", "Other", 18, "Good", "South Fire Station", "Stores"),
        ("Hose Nozzle (Adjustable)", "Hose", 16, "Good", "North Fire Station", "Hose bay"),
        ("Oxygen Cylinder (Medical)", "Medical", 6, "Needs Repair", "South Fire Station", "2 due for refill — flagged"),
    ]
    for name, cat, qty, cond, sname, note in equipment:
        db.execute(
            "INSERT INTO equipment (name, category, quantity, condition, station_id, location_note)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (name, cat, qty, cond, st_id[sname], note),
        )
    db.commit()

    # ------------------------------------------------------------- hydrants
    hydrants = [
        ("HYD-101", "Mall Road, outside Central Fire Station", "Operational", "2026-11-20", "2027-05-20", "Central Fire Station", ""),
        ("HYD-102", "Gulberg III, Main Boulevard", "Operational", "2026-11-20", "2027-05-20", "Central Fire Station", ""),
        ("HYD-103", "Liberty Market, main gate", "Low Pressure", "2026-11-18", "2026-12-18", "Central Fire Station", "Pressure 1.8 bar — WASA notified"),
        ("HYD-104", "Anarkali Bazaar, Akbari Gate", "Operational", "2026-10-05", "2027-04-05", "Central Fire Station", ""),
        ("HYD-201", "GT Road, Shahdara Chowk", "Operational", "2026-11-25", "2027-05-25", "North Fire Station", ""),
        ("HYD-202", "Baghbanpura, main road", "Damaged", "2026-11-25", "2026-12-15", "North Fire Station", "Cap missing, valve stiff — repair scheduled"),
        ("HYD-203", "Shalimar Link Road", "Operational", "2026-09-12", "2027-03-12", "North Fire Station", ""),
        ("HYD-301", "Ferozepur Road, Kalma Chowk", "Operational", "2026-11-28", "2027-05-28", "South Fire Station", ""),
        ("HYD-302", "Model Town, Block C park", "Out of Service", "2026-11-28", "2026-12-10", "South Fire Station", "No water — mains fault, WASA job open"),
        ("HYD-303", "Johar Town, Block F", "Operational", "2026-10-30", "2027-04-30", "South Fire Station", ""),
    ]
    for code, loc, status, last_i, next_i, sname, notes in hydrants:
        db.execute(
            "INSERT INTO hydrants (code, location, status, last_inspection, next_inspection,"
            " station_id, notes) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (code, loc, status, last_i, next_i, st_id[sname], notes),
        )
    db.commit()

    # --------------------------------------------------------------- drills
    today = datetime.now().date()
    drills = [
        ("Fire Drill", (today - timedelta(days=2)).isoformat(), "Central Fire Station", 18, "Pass", "High-rise evacuation, 12 minutes to muster point."),
        ("Rescue Drill", (today - timedelta(days=5)).isoformat(), "North Fire Station", 12, "Pass", "Vehicle extrication with hydraulic tools."),
        ("Hazmat Drill", (today - timedelta(days=9)).isoformat(), "South Fire Station", 14, "Needs Improvement", "Decontamination setup too slow — repeat in January."),
        ("Ladder Training", (today - timedelta(days=12)).isoformat(), "Central Fire Station", 10, "Pass", "Aerial ladder operations refresher."),
        ("First Aid", (today - timedelta(days=16)).isoformat(), "North Fire Station", 16, "Pass", "CPR and bleeding control refresher."),
        ("Pump Training", (today + timedelta(days=3)).isoformat(), "Central Fire Station", 12, None, "Scheduled — pump pressure drills."),
        ("Evacuation Drill", (today + timedelta(days=7)).isoformat(), "South Fire Station", 20, None, "Scheduled — school evacuation with Model Town school."),
        ("Fire Drill", (today + timedelta(days=10)).isoformat(), "North Fire Station", 15, None, "Scheduled — night drill, low-visibility conditions."),
    ]
    for dtype, ddate, sname, parts, outcome, notes in drills:
        db.execute(
            "INSERT INTO drills (drill_type, drill_date, station_id, participants, outcome,"
            " notes, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (dtype, ddate, st_id[sname], parts, outcome, notes, user_id["chief@firestation.local"]),
        )
    db.commit()

    # -------------------------------------------------------- notifications
    notes = [
        (user_id["dispatcher@firestation.local"], "New incident reported",
         "Accident reported at Shalimar Link Road — fuel leaking.", f"/incidents/{incident_ids[9]}"),
        (user_id["chief@firestation.local"], "Warehouse fire contained",
         "GT Road warehouse fire is contained. Two engines remain on site.", f"/incidents/{incident_ids[5]}"),
        (user_id["chief@firestation.local"], "Hydrant HYD-302 out of service",
         "Model Town hydrant has no water — WASA job is open.", "/hydrants"),
        (user_id["admin@firestation.local"], "Engine 4 in maintenance",
         "Pump seal replacement in progress at City Motors Workshop.", "/trucks"),
        (user_id["inspector@firestation.local"], "Inspection due",
         "Hydrant HYD-103 (Liberty Market) re-inspection due 18 Dec 2026.", "/hydrants"),
    ]
    for uid, title, msg, link in notes:
        db.execute(
            "INSERT INTO notifications (user_id, title, message, link) VALUES (?, ?, ?, ?)",
            (uid, title, msg, link),
        )
    db.commit()

    # ------------------------------------------------------------ settings
    settings = [
        ("department_name", "Lahore Fire & Rescue Service"),
        ("city", "Lahore"),
        ("emergency_number", "1122"),
        ("response_target_minutes", "10"),
        ("items_per_page", "10"),
        ("maintenance_reminder_days", "30"),
    ]
    for key, value in settings:
        db.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (key, value))
    db.commit()

    # ------------------------------------------------------------ audit log
    db.execute(
        "INSERT INTO audit_log (user_id, user_name, action, entity_type, entity_id, details)"
        " VALUES (?, ?, 'seed', 'system', NULL, 'Database seeded with demo data')",
        (user_id["admin@firestation.local"], "System Administrator"),
    )
    db.commit()
    db.close()
    print("Seeded: 12 users (6 roles), 3 stations, 6 trucks, 8 maintenance records,")
    print("12 incidents, 12 equipment items, 10 hydrants, 8 drills, 5 notifications.")
    print("Super Admin: admin@firestation.local / admin123")
    print("Other roles:  ops / chief / firefighter / dispatcher / inspector @firestation.local / student123")


if __name__ == "__main__":
    seed()
