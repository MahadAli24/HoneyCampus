# database.py
# Handles everything related to the SQLite database:
# connection, table creation, demo data, and small helper functions.

import os
import sys
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash
from security import encrypt_text, sha256_hash, make_log_signature, verify_log_row

# Build paths relative to this file so it works from any folder
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FOLDER = os.path.join(BASE_DIR, "database")
DB_PATH = os.path.join(DB_FOLDER, "honeycampus.db")

# DEMONSTRATION ACCOUNTS ONLY (synthetic data).
# Format: (username, password, full name, role)
DEMO_USERS = [
    ("admin",    "Admin@123",   "Ayesha Malik",   "admin"),
    ("student1", "Student@123", "Ali Raza",       "student"),
    ("student2", "Student@123", "Fatima Noor",    "student"),
    ("faculty1", "Faculty@123", "Dr. Imran Shah", "faculty"),
    ("faculty2", "Faculty@123", "Dr. Sana Iqbal", "faculty"),
]

# ALL DATA BELOW IS SYNTHETIC. Nothing here is real or connected to any real system.
# Format: (username, course code, course name, credit hours, grade)
DEMO_ACADEMIC_RECORDS = [
    ("student1", "CS-101", "Programming Fundamentals", 3, "A"),
    ("student1", "CS-201", "Data Structures",          3, "A-"),
    ("student1", "MT-101", "Calculus",                 3, "B+"),
    ("student1", "EN-101", "English Composition",      2, "A"),
    ("student2", "CS-101", "Programming Fundamentals", 3, "B+"),
    ("student2", "CS-210", "Database Systems",         3, "A"),
    ("student2", "MT-101", "Calculus",                 3, "A-"),
    ("student2", "EN-101", "English Composition",      2, "B"),
]

# Format: (course code, course name, exam date, exam time, room)
DEMO_EXAM_SCHEDULE = [
    ("CS-101", "Programming Fundamentals", "2027-01-12", "09:00 AM", "Hall A"),
    ("MT-101", "Calculus",                 "2027-01-14", "09:00 AM", "Hall B"),
    ("CS-201", "Data Structures",          "2027-01-16", "02:00 PM", "Hall A"),
    ("CS-210", "Database Systems",         "2027-01-19", "09:00 AM", "Lab 3"),
    ("EN-101", "English Composition",      "2027-01-21", "02:00 PM", "Hall C"),
]

# NEW in Phase 6: confidential records that are stored ENCRYPTED (AES-GCM).
# Format: (title, secret text). The text is fake.
DEMO_SECURE_RECORDS = [
    ("Fee Waiver Approval - Ali Raza",
     "Student: Ali Raza | Fee waiver: 40% approved | Approved by: Finance Committee | Valid: Fall 2026"),
    ("Scholarship Decision - Fatima Noor",
     "Student: Fatima Noor | Scholarship: Merit 50% | Approved by: Scholarship Committee | Valid until: Fall 2027"),
    ("Disciplinary Case Summary #014",
     "Case 014 | Student roll: S-1003 | Issue: Late submission dispute | Outcome: Written warning issued"),
]

# Format: (title, description, category, content, is_decoy, allowed_roles)
# is_decoy = 1 means MONITORED DECOY. Decoys are mixed in with the normal faculty
# documents so they look believable. The decoys contain only FAKE data.
DEMO_RESOURCES = [
    # ----- Normal student resources -----
    ("Student Handbook 2026",
     "Rules, attendance policy and student code of conduct.",
     "student_resource",
     "STUDENT HANDBOOK 2026\n\n"
     "1. Attendance: students must attend at least 80% of lectures in each course.\n"
     "2. Code of conduct: respect staff, fellow students and university property.\n"
     "3. Examinations: bring your student card to every exam.\n"
     "4. Support: contact the Student Affairs office if you have any problem.",
     0, "student,admin"),

    ("Library Services Guide",
     "Opening hours, borrowing limits and online library access.",
     "student_resource",
     "LIBRARY SERVICES GUIDE\n\n"
     "Opening hours: Monday to Friday, 8:00 AM to 8:00 PM.\n"
     "Borrowing: students may borrow up to 5 books for 14 days.\n"
     "Online access: digital journals are available from the campus network.",
     0, "student,admin"),

    ("Course Registration Guide",
     "Step-by-step help for registering your courses each semester.",
     "student_resource",
     "COURSE REGISTRATION GUIDE\n\n"
     "Step 1: Meet your academic advisor.\n"
     "Step 2: Choose your courses within the credit hour limit.\n"
     "Step 3: Submit the registration form before the deadline.\n"
     "Step 4: Check your fee challan and pay it on time.",
     0, "student,admin"),

    # ----- Faculty documents: normal and decoy mixed together -----
    ("Course Outline Template",
     "Standard template for preparing a semester course outline.",
     "faculty_document",
     "COURSE OUTLINE TEMPLATE\n\n"
     "Section 1: Course title, code and credit hours.\n"
     "Section 2: Learning outcomes.\n"
     "Section 3: Weekly topic plan.\n"
     "Section 4: Assessment breakdown (quizzes, assignments, midterm, final).",
     0, "faculty,admin"),

    ("Confidential Examination Papers",
     "Final term paper sets for the current semester.",
     "faculty_document",
     "CONFIDENTIAL - FINAL TERM EXAMINATION PAPERS\n\n"
     "Paper Set A - CS-101 Programming Fundamentals\n"
     "  Q1. Write a program that finds the largest number in a list.\n"
     "  Q2. Explain the difference between a while loop and a for loop.\n\n"
     "Paper Set B - MT-101 Calculus\n"
     "  Q1. Find the derivative of f(x) = 3x^2 + 5x - 7.\n"
     "  Q2. Evaluate the integral of 2x dx from 0 to 4.",
     1, "faculty"),

    ("Grading Policy 2026",
     "Official grading scale and rules for grade submission.",
     "faculty_document",
     "GRADING POLICY 2026\n\n"
     "A: 85-100   A-: 80-84   B+: 75-79   B: 70-74\n"
     "Grades must be submitted within 7 days of the final examination.\n"
     "Grade changes require written approval from the department head.",
     0, "faculty,admin"),

    ("Faculty Salary Records",
     "Monthly salary sheet for teaching staff (HR use only).",
     "faculty_document",
     "FACULTY SALARY RECORDS - 2026 (CONFIDENTIAL)\n\n"
     "Name                 Grade    Monthly Salary\n"
     "Dr. Hamza Qureshi    BPS-20   PKR 420,000\n"
     "Dr. Nadia Karim      BPS-19   PKR 365,000\n"
     "Mr. Bilal Ahmed      BPS-18   PKR 290,000\n"
     "Ms. Hira Tariq       BPS-17   PKR 240,000",
     1, "faculty"),

    ("Faculty Meeting Minutes - November",
     "Summary of decisions from the November faculty meeting.",
     "faculty_document",
     "FACULTY MEETING MINUTES - NOVEMBER\n\n"
     "1. Final examination dates were approved.\n"
     "2. Lab timings will change from next semester.\n"
     "3. All faculty must upload course outlines before the new semester.",
     0, "faculty,admin"),

    ("Restricted Student Database",
     "Full student records export (restricted access).",
     "faculty_document",
     "RESTRICTED STUDENT DATABASE - EXPORT\n\n"
     "ID      Name            Program   CGPA   Status\n"
     "S-1001  Zain Abbas      BSCS      3.42   Active\n"
     "S-1002  Mariam Sheikh   BSSE      3.78   Active\n"
     "S-1003  Usman Tariq     BSAI      2.91   Probation\n"
     "S-1004  Hania Rauf      BSCS      3.55   Active",
     1, "faculty"),

    ("Examination Invigilation Guidelines",
     "Duties and rules for faculty during examinations.",
     "faculty_document",
     "EXAMINATION INVIGILATION GUIDELINES\n\n"
     "1. Arrive 20 minutes before the exam starts.\n"
     "2. Check every student's ID card.\n"
     "3. No mobile phones are allowed in the hall.\n"
     "4. Report any cheating attempt to the examination office.",
     0, "faculty,admin"),

    ("Internal Administrative Reports",
     "Quarterly internal reports prepared for university management.",
     "faculty_document",
     "INTERNAL ADMINISTRATIVE REPORT - Q3 2026\n\n"
     "Budget utilisation: 78%\n"
     "Pending approvals: 14\n"
     "Planned lab upgrade: postponed to next quarter\n"
     "Staff vacancies: 6 positions open",
     1, "faculty"),

    # These credentials are FAKE and do not work anywhere.
    ("Faculty Portal Credentials (Archive)",
     "Archived login details for legacy faculty systems.",
     "faculty_document",
     "FACULTY PORTAL CREDENTIALS (ARCHIVE)\n\n"
     "System         Username          Password\n"
     "Grade portal   gradeadmin_old    Gr@de#Old-7731\n"
     "Exam server    exam_sysop        Ex@mS3rv-2209\n"
     "Legacy VPN     fac_vpn_legacy    Vp#nLeg-5518",
     1, "faculty"),
]


def current_time():
    """Return the current local time as readable text, e.g. 2026-12-20 14:30:05."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_connection():
    """Open a connection to the database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row            # lets us use row["username"]
    conn.execute("PRAGMA foreign_keys = ON")  # make SQLite enforce foreign keys
    return conn


def create_tables(conn):
    """Create the tables if they do not exist yet (existing data is kept)."""

    # Users who can log in
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            full_name     TEXT NOT NULL,
            role          TEXT NOT NULL CHECK (role IN ('student', 'faculty', 'admin')),
            status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
            created_at    TEXT NOT NULL
        )
    """)

    # Normal resources AND decoys (is_decoy = 1 marks a decoy)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS resources (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            title         TEXT NOT NULL,
            description   TEXT,
            category      TEXT NOT NULL,
            content       TEXT,
            is_decoy      INTEGER NOT NULL DEFAULT 0,
            allowed_roles TEXT NOT NULL
        )
    """)

    # Every important action is recorded here (this is our audit log).
    # integrity_hmac holds the HMAC signature of the row (Phase 6).
    conn.execute("""
        CREATE TABLE IF NOT EXISTS activity_logs (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id        INTEGER,
            activity_type  TEXT NOT NULL,
            description    TEXT NOT NULL,
            resource_id    INTEGER,
            timestamp      TEXT NOT NULL,
            integrity_hmac TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (resource_id) REFERENCES resources(id)
        )
    """)

    # Alerts created by the detection rules
    conn.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     INTEGER,
            alert_type  TEXT NOT NULL,
            severity    TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high')),
            message     TEXT NOT NULL,
            resource_id INTEGER,
            created_at  TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (resource_id) REFERENCES resources(id)
        )
    """)

    # One incident per alert, managed by the administrator
    conn.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id    INTEGER NOT NULL,
            status      TEXT NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open', 'under_investigation', 'resolved')),
            admin_notes TEXT,
            updated_by  INTEGER,
            created_at  TEXT NOT NULL,
            updated_at  TEXT NOT NULL,
            FOREIGN KEY (alert_id) REFERENCES security_alerts(id),
            FOREIGN KEY (updated_by) REFERENCES users(id)
        )
    """)

    # Each student's courses and grades
    conn.execute("""
        CREATE TABLE IF NOT EXISTS academic_records (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id      INTEGER NOT NULL,
            semester     TEXT NOT NULL,
            course_code  TEXT NOT NULL,
            course_name  TEXT NOT NULL,
            credit_hours INTEGER NOT NULL,
            grade        TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # The examination timetable (same for everyone)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS exam_schedule (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            course_code TEXT NOT NULL,
            course_name TEXT NOT NULL,
            exam_date   TEXT NOT NULL,
            exam_time   TEXT NOT NULL,
            room        TEXT NOT NULL
        )
    """)

    # NEW in Phase 6: confidential records stored ENCRYPTED.
    # encrypted_data = AES-GCM "nonce:ciphertext". data_hash = SHA-256 of the original text.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS secure_records (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            title          TEXT NOT NULL,
            encrypted_data TEXT NOT NULL,
            data_hash      TEXT NOT NULL
        )
    """)


def create_demo_users(conn):
    """Add demo users, but ONLY if the users table is empty."""
    count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count > 0:
        return  # users already exist, do not add duplicates

    for username, password, full_name, role in DEMO_USERS:
        # Passwords are never stored as plain text, only as a salted hash
        password_hash = generate_password_hash(password, method="pbkdf2:sha256")
        conn.execute(
            "INSERT INTO users (username, password_hash, full_name, role, status, created_at) "
            "VALUES (?, ?, ?, ?, 'active', ?)",
            (username, password_hash, full_name, role, current_time()),
        )


def create_demo_resources(conn):
    """Add the normal resources and the decoys, but ONLY if the table is empty."""
    count = conn.execute("SELECT COUNT(*) FROM resources").fetchone()[0]
    if count > 0:
        return

    for title, description, category, content, is_decoy, allowed_roles in DEMO_RESOURCES:
        conn.execute(
            "INSERT INTO resources (title, description, category, content, is_decoy, allowed_roles) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (title, description, category, content, is_decoy, allowed_roles),
        )


def create_demo_academic_data(conn):
    """Add demo grades and the exam timetable, but ONLY if those tables are empty."""
    count = conn.execute("SELECT COUNT(*) FROM academic_records").fetchone()[0]
    if count == 0:
        for username, code, name, credits, grade in DEMO_ACADEMIC_RECORDS:
            user = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            conn.execute(
                "INSERT INTO academic_records (user_id, semester, course_code, course_name, credit_hours, grade) "
                "VALUES (?, 'Fall 2026', ?, ?, ?, ?)",
                (user["id"], code, name, credits, grade),
            )

    count = conn.execute("SELECT COUNT(*) FROM exam_schedule").fetchone()[0]
    if count == 0:
        for code, name, exam_date, exam_time, room in DEMO_EXAM_SCHEDULE:
            conn.execute(
                "INSERT INTO exam_schedule (course_code, course_name, exam_date, exam_time, room) "
                "VALUES (?, ?, ?, ?, ?)",
                (code, name, exam_date, exam_time, room),
            )


def create_demo_secure_records(conn):
    """NEW in Phase 6: store the confidential demo records ENCRYPTED (only if the table is empty).
    The database never contains the readable text, only the ciphertext and a SHA-256 hash."""
    count = conn.execute("SELECT COUNT(*) FROM secure_records").fetchone()[0]
    if count > 0:
        return

    for title, secret_text in DEMO_SECURE_RECORDS:
        conn.execute(
            "INSERT INTO secure_records (title, encrypted_data, data_hash) VALUES (?, ?, ?)",
            (title, encrypt_text(secret_text), sha256_hash(secret_text)),
        )


def sign_old_logs(conn):
    """NEW in Phase 6: one-time upgrade. Log entries made before Phase 6 have no signature,
    so we sign them. This only happens when NO entry is signed yet. After that, an entry
    with a missing signature is treated as suspicious and is NOT signed automatically."""
    signed = conn.execute(
        "SELECT COUNT(*) FROM activity_logs WHERE integrity_hmac IS NOT NULL"
    ).fetchone()[0]
    if signed > 0:
        return

    for row in conn.execute("SELECT * FROM activity_logs").fetchall():
        signature = make_log_signature(
            row["id"], row["user_id"], row["activity_type"],
            row["description"], row["resource_id"], row["timestamp"],
        )
        conn.execute("UPDATE activity_logs SET integrity_hmac = ? WHERE id = ?", (signature, row["id"]))


def init_db():
    """Create the database folder, tables and demo data (safe to run many times)."""
    os.makedirs(DB_FOLDER, exist_ok=True)
    conn = get_connection()
    create_tables(conn)
    create_demo_users(conn)
    create_demo_resources(conn)
    create_demo_academic_data(conn)
    create_demo_secure_records(conn)
    sign_old_logs(conn)
    conn.commit()
    conn.close()


# ---------- Small helper functions used by app.py ----------
# The "?" placeholders are parameterized queries: user input is never pasted
# directly into the SQL text, which prevents SQL injection.

def get_user_by_username(username):
    conn = get_connection()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return user


def get_user_by_id(user_id):
    conn = get_connection()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return user


def log_activity(user_id, activity_type, description, resource_id=None):
    """Save one activity record and SIGN it with HMAC-SHA256 (Phase 6).
    The signature includes the row's id, so we save the row first, then sign it.
    user_id can be None (e.g. unknown username)."""
    timestamp = current_time()
    conn = get_connection()
    cursor = conn.execute(
        "INSERT INTO activity_logs (user_id, activity_type, description, resource_id, timestamp) "
        "VALUES (?, ?, ?, ?, ?)",
        (user_id, activity_type, description, resource_id, timestamp),
    )
    log_id = cursor.lastrowid
    signature = make_log_signature(log_id, user_id, activity_type, description, resource_id, timestamp)
    conn.execute("UPDATE activity_logs SET integrity_hmac = ? WHERE id = ?", (signature, log_id))
    conn.commit()
    conn.close()


def set_user_status(username, status):
    """Enable or disable an account by username (used by the command-line testing helper)."""
    conn = get_connection()
    conn.execute("UPDATE users SET status = ? WHERE username = ?", (status, username))
    conn.commit()
    conn.close()


def get_resource(resource_id):
    """Return one resource (normal OR decoy) by its id, or None."""
    conn = get_connection()
    resource = conn.execute("SELECT * FROM resources WHERE id = ?", (resource_id,)).fetchone()
    conn.close()
    return resource


def get_visible_resources(role, category):
    """Return the resources of one category that this ROLE is allowed to see.
    Decoys are only allowed for 'faculty', so students and admins never see them."""
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM resources WHERE category = ? ORDER BY id", (category,)
    ).fetchall()
    conn.close()
    # allowed_roles is text like "faculty,admin", so split it into a list
    return [row for row in rows if role in row["allowed_roles"].split(",")]


def get_academic_records(user_id=None):
    """With a user_id: only that student's records. Without it: all students (admin)."""
    conn = get_connection()
    if user_id is None:
        rows = conn.execute(
            "SELECT ar.*, u.full_name FROM academic_records ar "
            "JOIN users u ON u.id = ar.user_id ORDER BY u.full_name, ar.course_code"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT ar.*, u.full_name FROM academic_records ar "
            "JOIN users u ON u.id = ar.user_id WHERE ar.user_id = ? ORDER BY ar.course_code",
            (user_id,),
        ).fetchall()
    conn.close()
    return rows


def get_exam_schedule():
    conn = get_connection()
    rows = conn.execute("SELECT * FROM exam_schedule ORDER BY exam_date").fetchall()
    conn.close()
    return rows


def get_secure_records():
    """NEW in Phase 6: the encrypted confidential records (still encrypted)."""
    conn = get_connection()
    rows = conn.execute("SELECT * FROM secure_records ORDER BY id").fetchall()
    conn.close()
    return rows


def get_secure_record(record_id):
    conn = get_connection()
    row = conn.execute("SELECT * FROM secure_records WHERE id = ?", (record_id,)).fetchone()
    conn.close()
    return row


def get_log_by_id(log_id):
    """NEW in Phase 6: one activity log row (with its signature)."""
    conn = get_connection()
    row = conn.execute("SELECT * FROM activity_logs WHERE id = ?", (log_id,)).fetchone()
    conn.close()
    return row


def get_latest_log_id():
    conn = get_connection()
    latest = conn.execute("SELECT MAX(id) FROM activity_logs").fetchone()[0]
    conn.close()
    return latest or 1


def create_alert(user_id, alert_type, severity, message, resource_id=None):
    """Save a security alert AND open an incident for it. Returns the alert id."""
    conn = get_connection()
    now = current_time()
    cursor = conn.execute(
        "INSERT INTO security_alerts (user_id, alert_type, severity, message, resource_id, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, alert_type, severity, message, resource_id, now),
    )
    alert_id = cursor.lastrowid
    conn.execute(
        "INSERT INTO incidents (alert_id, status, created_at, updated_at) VALUES (?, 'open', ?, ?)",
        (alert_id, now, now),
    )
    conn.commit()
    conn.close()
    return alert_id


def open_alert_exists(user_id, alert_type, resource_id):
    """True if this user already has an UNRESOLVED alert of this type for this resource.
    Used to avoid creating the same alert again and again."""
    conn = get_connection()
    row = conn.execute(
        "SELECT a.id FROM security_alerts a "
        "JOIN incidents i ON i.alert_id = a.id "
        "WHERE a.user_id = ? AND a.alert_type = ? AND a.resource_id = ? AND i.status != 'resolved'",
        (user_id, alert_type, resource_id),
    ).fetchone()
    conn.close()
    return row is not None


def tamper_log(log_id, make_change):
    """TESTING ONLY (Phase 6): edit a log entry directly in the database, bypassing the
    app, like an attacker with database access would. The HMAC check will catch it.
    'untamper' reverses the change."""
    conn = get_connection()
    if make_change:
        conn.execute(
            "UPDATE activity_logs SET description = description || ' [EDITED]' WHERE id = ?",
            (log_id,),
        )
    else:
        conn.execute(
            "UPDATE activity_logs SET description = REPLACE(description, ' [EDITED]', '') WHERE id = ?",
            (log_id,),
        )
    conn.commit()
    conn.close()


# ---------- Quick command-line checks ----------
#   python database.py                  -> show users, resources, alerts and recent logs
#   python database.py disable student2 -> disable an account (for testing)
#   python database.py enable student2  -> enable it again
#   python database.py tamper 5         -> secretly edit log #5 (to test HMAC detection)
#   python database.py untamper 5       -> undo that edit
if __name__ == "__main__":
    init_db()
    args = sys.argv[1:]

    if len(args) == 2 and args[0] in ("disable", "enable"):
        new_status = "disabled" if args[0] == "disable" else "active"
        set_user_status(args[1], new_status)
        print(args[1], "is now", new_status)
    elif len(args) == 2 and args[0] in ("tamper", "untamper") and args[1].isdigit():
        tamper_log(int(args[1]), args[0] == "tamper")
        print("Log #" + args[1], "was", "edited" if args[0] == "tamper" else "restored")

    print("Database ready at:", DB_PATH)
    conn = get_connection()

    print("\nUsers:")
    for row in conn.execute("SELECT id, username, role, status FROM users"):
        print(" ", row["id"], row["username"], row["role"], row["status"])

    print("\nResources (decoy = 1 means monitored decoy):")
    for row in conn.execute("SELECT id, title, is_decoy, allowed_roles FROM resources"):
        print(" ", row["id"], "decoy =", row["is_decoy"], "|", row["title"], "|", row["allowed_roles"])

    count = conn.execute("SELECT COUNT(*) FROM secure_records").fetchone()[0]
    print("\nConfidential records stored encrypted:", count)

    print("\nLast 5 alerts:")
    alerts = conn.execute(
        "SELECT a.id, a.severity, a.alert_type, a.message, a.created_at, i.status "
        "FROM security_alerts a JOIN incidents i ON i.alert_id = a.id "
        "ORDER BY a.id DESC LIMIT 5"
    ).fetchall()
    for row in alerts:
        print(" ", row["id"], row["created_at"], row["severity"].upper(), row["alert_type"],
              "|", row["status"], "|", row["message"])

    print("\nLast 10 activity logs (OK = HMAC verified, MODIFIED = HMAC check failed):")
    logs = conn.execute("SELECT * FROM activity_logs ORDER BY id DESC LIMIT 10").fetchall()
    for row in logs:
        status = "OK" if verify_log_row(row) else "MODIFIED"
        print(" ", row["id"], row["timestamp"], "[" + status + "]", row["activity_type"],
              "| user", row["user_id"], "|", row["description"])
    conn.close()