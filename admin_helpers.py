# admin_helpers.py
# Database queries and actions used by the administrator pages.
# All queries use "?" placeholders (parameterized queries) to prevent SQL injection.

from database import get_connection, current_time

# The three allowed incident statuses
INCIDENT_STATUSES = ("open", "under_investigation", "resolved")

# Start of the SQL used to read activity logs together with the user's name.
# LEFT JOIN is used because some logs have no user (e.g. an unknown username).
LOG_SELECT = (
    "SELECT l.*, u.username, u.full_name FROM activity_logs l "
    "LEFT JOIN users u ON u.id = l.user_id "
)


def count_rows(conn, sql, params=()):
    """Run a COUNT(*) query and return the number."""
    return conn.execute(sql, params).fetchone()[0]


# ---------------------------------------------------------------
# DASHBOARD STATISTICS
# ---------------------------------------------------------------
def get_dashboard_stats():
    conn = get_connection()
    stats = {
        "total_users":    count_rows(conn, "SELECT COUNT(*) FROM users"),
        "active_users":   count_rows(conn, "SELECT COUNT(*) FROM users WHERE status = 'active'"),
        "disabled_users": count_rows(conn, "SELECT COUNT(*) FROM users WHERE status = 'disabled'"),
        "total_alerts":   count_rows(conn, "SELECT COUNT(*) FROM security_alerts"),
        "high_alerts":    count_rows(conn, "SELECT COUNT(*) FROM security_alerts WHERE severity = 'high'"),
        "decoy_interactions": count_rows(
            conn, "SELECT COUNT(*) FROM activity_logs WHERE activity_type = 'DECOY_ACCESS'"),
        "incidents_open": count_rows(conn, "SELECT COUNT(*) FROM incidents WHERE status = 'open'"),
        "incidents_investigating": count_rows(
            conn, "SELECT COUNT(*) FROM incidents WHERE status = 'under_investigation'"),
        "incidents_resolved": count_rows(conn, "SELECT COUNT(*) FROM incidents WHERE status = 'resolved'"),
    }
    conn.close()
    stats["unresolved_incidents"] = stats["incidents_open"] + stats["incidents_investigating"]
    return stats


# ---------------------------------------------------------------
# CHARTS (simple bars: each bar gets a percentage of the biggest value)
# ---------------------------------------------------------------
def make_bar_data(rows):
    """Turn rows with 'label' and 'total' into bars with a percent width."""
    biggest = 1
    for row in rows:
        if row["total"] > biggest:
            biggest = row["total"]

    bars = []
    for row in rows:
        bars.append({
            "label": row["label"],
            "count": row["total"],
            "percent": round(row["total"] / biggest * 100),
        })
    return bars


def get_alert_bars():
    """Number of alerts for each alert type."""
    conn = get_connection()
    rows = conn.execute(
        "SELECT alert_type AS label, COUNT(*) AS total "
        "FROM security_alerts GROUP BY alert_type ORDER BY total DESC"
    ).fetchall()
    conn.close()
    return make_bar_data(rows)


def get_decoy_bars():
    """Number of interactions for each decoy resource."""
    conn = get_connection()
    rows = conn.execute(
        "SELECT r.title AS label, COUNT(*) AS total "
        "FROM activity_logs l JOIN resources r ON r.id = l.resource_id "
        "WHERE l.activity_type = 'DECOY_ACCESS' GROUP BY r.id ORDER BY total DESC"
    ).fetchall()
    conn.close()
    return make_bar_data(rows)


# ---------------------------------------------------------------
# ALERTS AND INCIDENTS (each alert has exactly one incident)
# ---------------------------------------------------------------
def get_alert_rows(status=None, limit=None):
    """Alerts with their incident status. Optionally filter by incident status
    and/or limit how many rows are returned. Newest first."""
    sql = (
        "SELECT a.id AS alert_id, a.alert_type, a.severity, a.message, a.created_at, "
        "       u.username, u.full_name, i.id AS incident_id, i.status AS incident_status "
        "FROM security_alerts a "
        "JOIN incidents i ON i.alert_id = a.id "
        "LEFT JOIN users u ON u.id = a.user_id "
    )
    params = []
    if status is not None:
        sql += "WHERE i.status = ? "
        params.append(status)
    sql += "ORDER BY a.id DESC "
    if limit is not None:
        sql += "LIMIT ?"
        params.append(limit)

    conn = get_connection()
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return rows


def get_incident(incident_id):
    """Everything about one incident: its alert, the account and the resource."""
    conn = get_connection()
    row = conn.execute(
        "SELECT i.id AS incident_id, i.status, i.admin_notes, i.created_at AS incident_created, "
        "       i.updated_at, ub.username AS updated_by_name, "
        "       a.id AS alert_id, a.alert_type, a.severity, a.message, "
        "       a.created_at AS alert_created, a.user_id, a.resource_id, "
        "       u.username, u.full_name, u.role, u.status AS user_status, "
        "       r.title AS resource_title, r.is_decoy "
        "FROM incidents i "
        "JOIN security_alerts a ON a.id = i.alert_id "
        "LEFT JOIN users u ON u.id = a.user_id "
        "LEFT JOIN users ub ON ub.id = i.updated_by "
        "LEFT JOIN resources r ON r.id = a.resource_id "
        "WHERE i.id = ?",
        (incident_id,),
    ).fetchone()
    conn.close()
    return row


def update_incident(incident_id, new_status, notes, admin_id):
    """Change an incident's status and notes, and remember which admin did it."""
    conn = get_connection()
    conn.execute(
        "UPDATE incidents SET status = ?, admin_notes = ?, updated_by = ?, updated_at = ? "
        "WHERE id = ?",
        (new_status, notes, admin_id, current_time(), incident_id),
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------
# ACTIVITY LOGS
# ---------------------------------------------------------------
def get_recent_suspicious(limit):
    """Recent events that may be suspicious (the types are fixed text, not user input)."""
    conn = get_connection()
    rows = conn.execute(
        LOG_SELECT +
        "WHERE l.activity_type IN ('DECOY_ACCESS', 'ACCESS_DENIED', 'LOGIN_FAILED', 'LOGIN_BLOCKED') "
        "ORDER BY l.id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return rows


def get_recent_logins(limit):
    """Recent login and logout events."""
    conn = get_connection()
    rows = conn.execute(
        LOG_SELECT +
        "WHERE l.activity_type IN ('LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_BLOCKED', 'LOGOUT') "
        "ORDER BY l.id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return rows


def get_all_logs(limit):
    conn = get_connection()
    rows = conn.execute(LOG_SELECT + "ORDER BY l.id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return rows


def get_related_logs(user_id, limit=20):
    """The latest events by one account (used when investigating an incident)."""
    conn = get_connection()
    rows = conn.execute(
        LOG_SELECT + "WHERE l.user_id = ? ORDER BY l.id DESC LIMIT ?",
        (user_id, limit),
    ).fetchall()
    conn.close()
    return rows


# ---------------------------------------------------------------
# USERS
# ---------------------------------------------------------------
def get_all_users():
    conn = get_connection()
    rows = conn.execute(
        "SELECT id, username, full_name, role, status, created_at FROM users ORDER BY id"
    ).fetchall()
    conn.close()
    return rows


def set_account_status(user_id, status):
    """Disable ('disabled') or re-enable ('active') an account."""
    conn = get_connection()
    conn.execute("UPDATE users SET status = ? WHERE id = ?", (status, user_id))
    conn.commit()
    conn.close()