# database.py
# Handles everything related to the SQLite database:
# connection, table creation, demo data, and small helper functions.

import os
import sys
import sqlite3
from datetime import datetime
from werkzeug.security import generate_password_hash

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
    """Create the 5 tables if they do not exist yet (existing data is kept)."""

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

    # Every important action is recorded here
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


def init_db():
    """Create the database folder, tables and demo users (safe to run many times)."""
    os.makedirs(DB_FOLDER, exist_ok=True)
    conn = get_connection()
    create_tables(conn)
    create_demo_users(conn)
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
    """Save one activity record. user_id can be None (e.g. unknown username).
    The integrity_hmac column stays empty for now; Phase 6 will fill it."""
    conn = get_connection()
    conn.execute(
        "INSERT INTO activity_logs (user_id, activity_type, description, resource_id, timestamp) "
        "VALUES (?, ?, ?, ?, ?)",
        (user_id, activity_type, description, resource_id, current_time()),
    )
    conn.commit()
    conn.close()


def set_user_status(username, status):
    """Enable or disable an account. (Phase 5 will call this from the admin dashboard.)"""
    conn = get_connection()
    conn.execute("UPDATE users SET status = ? WHERE username = ?", (status, username))
    conn.commit()
    conn.close()


# ---------- Quick command-line checks ----------
#   python database.py                  -> show users and the last 10 activity logs
#   python database.py disable student2 -> disable an account (for testing)
#   python database.py enable student2  -> enable it again
if __name__ == "__main__":
    init_db()

    if len(sys.argv) == 3 and sys.argv[1] in ("disable", "enable"):
        new_status = "disabled" if sys.argv[1] == "disable" else "active"
        set_user_status(sys.argv[2], new_status)
        print(sys.argv[2], "is now", new_status)

    print("Database ready at:", DB_PATH)
    conn = get_connection()
    print("\nUsers:")
    for row in conn.execute("SELECT id, username, role, status FROM users"):
        print(" ", row["id"], row["username"], row["role"], row["status"])

    print("\nLast 10 activity logs:")
    logs = conn.execute(
        "SELECT id, user_id, activity_type, description, timestamp "
        "FROM activity_logs ORDER BY id DESC LIMIT 10"
    ).fetchall()
    for row in logs:
        print(" ", row["id"], row["timestamp"], row["activity_type"], "| user", row["user_id"], "|", row["description"])
    conn.close()