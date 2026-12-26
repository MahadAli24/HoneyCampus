# detection.py
# Rule-based suspicious activity detection (no machine learning).
#
# How it works: app.py saves an event in the activity log, then calls ONE rule.
# The rule looks at the log, decides if the behaviour is suspicious, and if so
# creates an alert (which also opens an incident for the administrator).

from datetime import datetime, timedelta
from database import get_connection, create_alert, open_alert_exists

# ---------------------------------------------------------------
# RULE SETTINGS: change these numbers to make the rules stricter or looser
# ---------------------------------------------------------------
FAILED_LOGIN_LIMIT = 5              # Rule 2: this many failed logins ...
FAILED_LOGIN_WINDOW_MINUTES = 10    # ... within this many minutes

DENIED_ACCESS_LIMIT = 3             # Rule 3: this many denied attempts ...
DENIED_ACCESS_WINDOW_MINUTES = 10   # ... within this many minutes


def count_recent_activities(user_id, activity_type, minutes):
    """Count how many times this user did this type of activity in the last N minutes."""
    # Timestamps are saved as text like 2026-12-26 17:05:40, so comparing them
    # as text also compares them in time order.
    cutoff = (datetime.now() - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    row = conn.execute(
        "SELECT COUNT(*) FROM activity_logs "
        "WHERE user_id = ? AND activity_type = ? AND timestamp >= ?",
        (user_id, activity_type, cutoff),
    ).fetchone()
    conn.close()
    return row[0]


def unresolved_alert_exists(user_id, alert_type):
    """True if this user already has an alert of this type that is not resolved yet.
    This stops the same alert from being created again and again."""
    conn = get_connection()
    row = conn.execute(
        "SELECT a.id FROM security_alerts a "
        "JOIN incidents i ON i.alert_id = a.id "
        "WHERE a.user_id = ? AND a.alert_type = ? AND i.status != 'resolved'",
        (user_id, alert_type),
    ).fetchone()
    conn.close()
    return row is not None


def check_decoy_access(user, resource):
    """RULE 1: any interaction with a monitored decoy creates a HIGH priority alert.

    Duplicate prevention: if this user already has an unresolved alert for this
    same decoy, we do not create another one. (Every interaction is still saved
    in the activity log by app.py, so nothing is hidden from the administrator.)
    """
    if open_alert_exists(user["id"], "DECOY_ACCESS", resource["id"]):
        return None

    message = (
        f"{user['full_name']} ({user['username']}, {user['role']}) "
        f"opened the monitored decoy '{resource['title']}'"
    )
    return create_alert(user["id"], "DECOY_ACCESS", "high", message, resource["id"])


def check_failed_logins(user):
    """RULE 2: too many failed logins on one account in a short time.
    This can mean someone is guessing the password (brute force)."""
    count = count_recent_activities(user["id"], "LOGIN_FAILED", FAILED_LOGIN_WINDOW_MINUTES)

    if count < FAILED_LOGIN_LIMIT:
        return None
    if unresolved_alert_exists(user["id"], "FAILED_LOGINS"):
        return None

    message = (
        f"{count} failed login attempts on account '{user['username']}' "
        f"within {FAILED_LOGIN_WINDOW_MINUTES} minutes"
    )
    return create_alert(user["id"], "FAILED_LOGINS", "medium", message)


def check_denied_access(user):
    """RULE 3: a logged-in user keeps trying to open things they are not allowed to open.
    This can mean the user is exploring the system for something to abuse."""
    count = count_recent_activities(user["id"], "ACCESS_DENIED", DENIED_ACCESS_WINDOW_MINUTES)

    if count < DENIED_ACCESS_LIMIT:
        return None
    if unresolved_alert_exists(user["id"], "REPEATED_DENIED_ACCESS"):
        return None

    message = (
        f"{count} denied access attempts by '{user['username']}' "
        f"within {DENIED_ACCESS_WINDOW_MINUTES} minutes"
    )
    return create_alert(user["id"], "REPEATED_DENIED_ACCESS", "medium", message)