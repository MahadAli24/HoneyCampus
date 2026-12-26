# detection.py
# Rule-based suspicious activity detection (no machine learning).
# Phase 3: only Rule 1 (decoy interaction).
# Phase 4 adds Rule 2 (repeated failed logins) and Rule 3 (repeated denied access).

from database import create_alert, open_alert_exists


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