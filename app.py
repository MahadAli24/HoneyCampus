# app.py
# Main Flask application: login, sessions, role-based access control,
# the university portal, decoy monitoring and the administrator pages.

import os
import secrets
from datetime import timedelta
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, g, abort
from werkzeug.security import check_password_hash

from database import (
    init_db, get_user_by_username, get_user_by_id, log_activity,
    get_resource, get_visible_resources, get_academic_records, get_exam_schedule,
    get_secure_records, get_secure_record, get_log_by_id, get_latest_log_id,
)
from security import (
    get_csrf_token, check_csrf, decrypt_text, tamper_with, sha256_hash, hash_matches,
    make_log_signature, signatures_match, verify_log_row,
)
from detection import check_decoy_access, check_failed_logins, check_denied_access
from admin_helpers import (
    INCIDENT_STATUSES, get_dashboard_stats, get_alert_rows, get_recent_suspicious,
    get_recent_logins, get_all_logs, get_related_logs, get_incident, get_all_users,
    update_incident, set_account_status, get_alert_bars, get_decoy_bars,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def load_secret_key():
    """Flask needs a secret key to sign session cookies.
    We generate a random one the first time and keep it in a separate file,
    so it is not hardcoded in the source code."""
    key_file = os.path.join(BASE_DIR, "secret_key.txt")
    if not os.path.exists(key_file):
        with open(key_file, "w") as f:
            f.write(secrets.token_hex(32))
    with open(key_file, "r") as f:
        return f.read().strip()


app = Flask(__name__)
app.secret_key = load_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True      # JavaScript cannot read the cookie
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"     # extra protection against forged requests
app.permanent_session_lifetime = timedelta(minutes=30)  # auto logout after 30 minutes
app.jinja_env.globals["csrf_token"] = get_csrf_token    # lets templates call {{ csrf_token() }}

# Create the database, demo users and demo data if they do not exist yet
init_db()


# ---------------------------------------------------------------
# ROLE-BASED ACCESS CONTROL (RBAC)
# One simple table: which roles may open which PAGE.
# (Individual documents also have their own allowed_roles in the database.)
# ---------------------------------------------------------------
PERMISSIONS = {
    "student_dashboard":   ["student"],
    "faculty_dashboard":   ["faculty"],
    "own_records":         ["student", "admin"],
    "exam_schedule":       ["student", "faculty", "admin"],
    "student_resources":   ["student", "admin"],
    "faculty_resources":   ["faculty", "admin"],
    "security_dashboard":  ["admin"],
    "incident_management": ["admin"],
    "user_management":     ["admin"],
}

# Where each role lands after logging in
DASHBOARD_FOR_ROLE = {
    "student": "student_dashboard",
    "faculty": "faculty_dashboard",
    "admin":   "admin_dashboard",
}


def login_required(view):
    """Decorator: a decorator is a function that wraps another function to add a check
    before it runs. This one makes sure the visitor is logged in with an ACTIVE account.
    The account is re-checked in the database on every request, so if an
    administrator disables a user, that user is kicked out immediately."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if user_id is None:
            return redirect(url_for("login"))

        user = get_user_by_id(user_id)
        if user is None or user["status"] != "active":
            session.clear()
            flash("Your session has ended. Please log in again.", "warning")
            return redirect(url_for("login"))

        g.user = user  # g holds data for this one request (the current user)
        return view(*args, **kwargs)
    return wrapped


def permission_required(permission):
    """Decorator: checks on the SERVER that the user's role is allowed.
    Hiding a link in the page is not security, because anyone can type the URL,
    so every protected route is checked here. Denied attempts are logged."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user["role"] not in PERMISSIONS[permission]:
                log_activity(
                    g.user["id"],
                    "ACCESS_DENIED",
                    "Role '" + g.user["role"] + "' was denied access to " + request.path,
                )
                check_denied_access(g.user)   # Rule 3: repeated denied access
                return render_template(
                    "access_denied.html",
                    resource_name=permission.replace("_", " "),
                ), 403
            return view(*args, **kwargs)
        return wrapped
    return decorator


# ---------------------------------------------------------------
# LOGIN / LOGOUT
# ---------------------------------------------------------------
@app.route("/")
def index():
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    # --- POST: the login form was submitted ---
    check_csrf()

    # Input validation: remove spaces and limit length
    username = request.form.get("username", "").strip()[:50]
    password = request.form.get("password", "")[:200]

    if username == "" or password == "":
        flash("Please enter both username and password.", "danger")
        return render_template("login.html"), 400

    user = get_user_by_username(username)

    # check_password_hash compares the typed password with the stored salted hash
    password_ok = user is not None and check_password_hash(user["password_hash"], password)

    if not password_ok:
        # Same message for "wrong user" and "wrong password" so attackers learn nothing
        user_id = user["id"] if user else None
        log_activity(user_id, "LOGIN_FAILED", "Failed login attempt for username '" + username + "'")
        if user is not None:
            check_failed_logins(user)   # Rule 2: repeated failed logins on a real account
        flash("Invalid username or password.", "danger")
        return render_template("login.html"), 401

    if user["status"] != "active":
        log_activity(user["id"], "LOGIN_BLOCKED", "Correct password, but the account is disabled")
        flash("This account is disabled. Please contact the administrator.", "warning")
        return render_template("login.html"), 403

    # Login successful: start a fresh session
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    log_activity(user["id"], "LOGIN_SUCCESS", "User logged in")
    return redirect(url_for("dashboard"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    check_csrf()
    log_activity(g.user["id"], "LOGOUT", "User logged out")
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    # Send each role to its own dashboard
    return redirect(url_for(DASHBOARD_FOR_ROLE[g.user["role"]]))


# ---------------------------------------------------------------
# HEARTBEAT
# Every logged-in page asks this route every 5 seconds: "is my account still active?"
# It only answers yes/no about the caller's OWN session, changes nothing and logs
# nothing, so it is safe to call again and again.
# ---------------------------------------------------------------
@app.route("/session-check")
def session_check():
    user = None
    if "user_id" in session:
        user = get_user_by_id(session["user_id"])
    active = user is not None and user["status"] == "active"
    return {"active": active}


# ---------------------------------------------------------------
# STUDENT AND FACULTY DASHBOARDS
# ---------------------------------------------------------------
@app.route("/student")
@login_required
@permission_required("student_dashboard")
def student_dashboard():
    return render_template("student_dashboard.html")


@app.route("/faculty")
@login_required
@permission_required("faculty_dashboard")
def faculty_dashboard():
    return render_template("faculty_dashboard.html")


# ---------------------------------------------------------------
# UNIVERSITY PORTAL PAGES
# ---------------------------------------------------------------
@app.route("/academic-records")
@login_required
@permission_required("own_records")
def academic_records():
    if g.user["role"] == "admin":
        records = get_academic_records()                 # admin sees all students
    else:
        records = get_academic_records(g.user["id"])     # a student sees ONLY their own rows

    log_activity(g.user["id"], "RESOURCE_ACCESS", "Viewed academic records")
    total_credits = sum(r["credit_hours"] for r in records)
    return render_template(
        "academic_records.html",
        records=records,
        show_student=(g.user["role"] == "admin"),
        total_credits=total_credits,
    )


@app.route("/exam-schedule")
@login_required
@permission_required("exam_schedule")
def exam_schedule():
    log_activity(g.user["id"], "RESOURCE_ACCESS", "Viewed examination schedule")
    return render_template("exam_schedule.html", exams=get_exam_schedule())


@app.route("/student-resources")
@login_required
@permission_required("student_resources")
def student_resources():
    resources = get_visible_resources(g.user["role"], "student_resource")
    return render_template(
        "resources.html",
        title="Student Resources",
        intro="Guides and documents for students.",
        resources=resources,
    )


@app.route("/faculty-resources")
@login_required
@permission_required("faculty_resources")
def faculty_resources():
    # Decoys are in this list for faculty. The page never tells the user which are decoys.
    resources = get_visible_resources(g.user["role"], "faculty_document")
    return render_template(
        "resources.html",
        title="Faculty Resources",
        intro="Documents for teaching and examination staff.",
        resources=resources,
    )


# ---------------------------------------------------------------
# ONE ROUTE SERVES EVERY DOCUMENT (normal AND decoy)
# This is where decoy interactions are detected, on the SERVER.
# ---------------------------------------------------------------
@app.route("/resource/<int:resource_id>")
@login_required
def view_resource(resource_id):
    resource = get_resource(resource_id)
    if resource is None:
        abort(404)

    # Step 1: normal role check using the document's own allowed_roles
    if g.user["role"] not in resource["allowed_roles"].split(","):
        log_activity(
            g.user["id"],
            "ACCESS_DENIED",
            "Role '" + g.user["role"] + "' was denied access to '" + resource["title"] + "'",
            resource["id"],
        )
        check_denied_access(g.user)   # Rule 3: repeated denied access
        return render_template("access_denied.html", resource_name="this resource"), 403

    # Step 2: is this a monitored decoy? (is_decoy is stored in the database,
    # so the user cannot fake it or avoid it from the browser)
    if resource["is_decoy"] == 1:
        log_activity(
            g.user["id"],
            "DECOY_ACCESS",
            "Opened monitored decoy '" + resource["title"] + "'",
            resource["id"],
        )
        check_decoy_access(g.user, resource)   # Rule 1: creates a high-priority alert
    else:
        log_activity(
            g.user["id"],
            "RESOURCE_ACCESS",
            "Opened '" + resource["title"] + "'",
            resource["id"],
        )

    # Step 3: show the document. Decoy and normal look exactly the same to the user,
    # so a snooping user is not warned that they were detected.
    return render_template("resource_view.html", resource=resource)


# ---------------------------------------------------------------
# ADMINISTRATOR: SECURITY DASHBOARD, ALERTS, LOGS
# ---------------------------------------------------------------
@app.route("/admin")
@login_required
@permission_required("security_dashboard")
def admin_dashboard():
    return render_template(
        "admin_dashboard.html",
        stats=get_dashboard_stats(),
        recent_alerts=get_alert_rows(limit=5),
        suspicious=get_recent_suspicious(8),
        logins=get_recent_logins(8),
        alert_bars=get_alert_bars(),
        decoy_bars=get_decoy_bars(),
    )


@app.route("/admin/alerts")
@login_required
@permission_required("security_dashboard")
def admin_alerts():
    return render_template("alerts.html", alerts=get_alert_rows())


@app.route("/admin/logs")
@login_required
@permission_required("security_dashboard")
def admin_logs():
    # NEW in Phase 6: check the HMAC signature of every log row we are about to show
    logs = []
    broken = 0
    for row in get_all_logs(100):
        valid = verify_log_row(row)
        if not valid:
            broken += 1
        logs.append({"row": row, "valid": valid})
    return render_template("activity_logs.html", logs=logs, broken=broken)


# ---------------------------------------------------------------
# NEW in Phase 6: CRYPTOGRAPHY DEMONSTRATION PAGE (administrator only)
# One page with working demos of AES-GCM, SHA-256 and HMAC.
# ---------------------------------------------------------------
@app.route("/admin/crypto", methods=["GET", "POST"])
@login_required
@permission_required("security_dashboard")
def crypto_demo():
    aes_result = None
    sha_result = None
    hmac_result = None
    text_a = "Exam result: CS-101 = A"      # default texts for the SHA-256 comparison
    text_b = "Exam result: CS-101 = B"

    if request.method == "POST":
        check_csrf()
        demo = request.form.get("demo", "")

        # ----- Demo 1: AES-GCM decrypt, or decrypt after tampering -----
        if demo == "aes":
            record = get_secure_record(request.form.get("record_id", type=int))
            action = request.form.get("action", "")
            if record is None:
                flash("Record not found.", "danger")
            elif action == "tamper":
                # Change one character of the ciphertext, then try to decrypt it
                changed = tamper_with(record["encrypted_data"])
                aes_result = {
                    "mode": "tamper", "title": record["title"],
                    "stored": changed, "plaintext": decrypt_text(changed),
                }
            else:
                aes_result = {
                    "mode": "decrypt", "title": record["title"],
                    "stored": record["encrypted_data"],
                    "plaintext": decrypt_text(record["encrypted_data"]),
                }
                # Reading confidential data is an administrator action, so it is logged
                log_activity(g.user["id"], "ADMIN_ACTION",
                             "Decrypted confidential record '" + record["title"] + "'")

        # ----- Demo 2a: SHA-256 of two texts -----
        elif demo == "sha_text":
            text_a = request.form.get("text_a", "")[:300]
            text_b = request.form.get("text_b", "")[:300]
            hash_a = sha256_hash(text_a)
            hash_b = sha256_hash(text_b)
            sha_result = {"mode": "text", "hash_a": hash_a, "hash_b": hash_b, "same": hash_a == hash_b}

        # ----- Demo 2b: verify the stored hash of every encrypted record -----
        elif demo == "sha_records":
            checks = []
            for record in get_secure_records():
                plain = decrypt_text(record["encrypted_data"])
                ok = plain is not None and hash_matches(plain, record["data_hash"])
                checks.append({"title": record["title"], "hash": record["data_hash"], "ok": ok})
            sha_result = {"mode": "records", "checks": checks}

        # ----- Demo 3: HMAC verification of one audit log record -----
        elif demo == "hmac":
            log = get_log_by_id(request.form.get("log_id", type=int))
            pretend_text = request.form.get("pretend_description", "").strip()[:300]
            if log is None:
                flash("Log record not found.", "danger")
            else:
                # If the admin typed a "pretend" description, we test what would happen
                # if an attacker had changed it. The real database is NOT modified.
                description_used = pretend_text if pretend_text else log["description"]
                recomputed = make_log_signature(
                    log["id"], log["user_id"], log["activity_type"],
                    description_used, log["resource_id"], log["timestamp"],
                )
                stored = log["integrity_hmac"]
                hmac_result = {
                    "log": log,
                    "description_used": description_used,
                    "altered": pretend_text != "",
                    "stored": stored,
                    "recomputed": recomputed,
                    "match": stored is not None and signatures_match(recomputed, stored),
                }

    return render_template(
        "crypto_demo.html",
        records=get_secure_records(),
        aes_result=aes_result,
        sha_result=sha_result,
        hmac_result=hmac_result,
        text_a=text_a,
        text_b=text_b,
        default_log_id=get_latest_log_id(),
    )


# ---------------------------------------------------------------
# ADMINISTRATOR: INCIDENT MANAGEMENT
# ---------------------------------------------------------------
@app.route("/incidents")
@login_required
@permission_required("incident_management")
def incidents():
    # Optional filter, e.g. /incidents?status=open (only known statuses are accepted)
    status = request.args.get("status")
    if status not in INCIDENT_STATUSES:
        status = None
    return render_template("incidents.html", incidents=get_alert_rows(status=status),
                           current_status=status)


@app.route("/incidents/<int:incident_id>")
@login_required
@permission_required("incident_management")
def incident_detail(incident_id):
    incident = get_incident(incident_id)
    if incident is None:
        abort(404)

    related_logs = []
    if incident["user_id"] is not None:
        related_logs = get_related_logs(incident["user_id"], 20)
    return render_template("incident_detail.html", incident=incident, related_logs=related_logs)


@app.route("/incidents/<int:incident_id>/update", methods=["POST"])
@login_required
@permission_required("incident_management")
def update_incident_status(incident_id):
    check_csrf()
    if get_incident(incident_id) is None:
        abort(404)

    new_status = request.form.get("new_status", "")
    notes = request.form.get("notes", "").strip()[:500]   # validate: limit the length

    if new_status not in INCIDENT_STATUSES:
        flash("Invalid incident status.", "danger")
        return redirect(url_for("incident_detail", incident_id=incident_id))

    update_incident(incident_id, new_status, notes, g.user["id"])
    readable_status = new_status.replace("_", " ")
    # Every administrator action is recorded in the audit log
    log_activity(g.user["id"], "ADMIN_ACTION",
                 "Set incident #" + str(incident_id) + " to '" + readable_status + "'")
    flash("Incident #" + str(incident_id) + " is now: " + readable_status + ".", "success")
    return redirect(url_for("incident_detail", incident_id=incident_id))


# ---------------------------------------------------------------
# ADMINISTRATOR: USER ACCOUNTS
# ---------------------------------------------------------------
@app.route("/users")
@login_required
@permission_required("user_management")
def users_page():
    return render_template("users.html", users=get_all_users())


@app.route("/users/<int:user_id>/status", methods=["POST"])
@login_required
@permission_required("user_management")
def change_user_status(user_id):
    check_csrf()
    target = get_user_by_id(user_id)
    action = request.form.get("action", "")
    incident_id = request.form.get("incident_id", type=int)   # set when coming from an incident page

    if target is None or action not in ("disable", "enable"):
        flash("Invalid request.", "danger")
    elif target["id"] == g.user["id"]:
        flash("You cannot disable your own account.", "danger")
    else:
        if action == "disable":
            set_account_status(target["id"], "disabled")
            log_activity(g.user["id"], "ADMIN_ACTION", "Disabled account '" + target["username"] + "'")
            flash("Account '" + target["username"] + "' has been disabled.", "warning")
        else:
            set_account_status(target["id"], "active")
            log_activity(g.user["id"], "ADMIN_ACTION", "Re-enabled account '" + target["username"] + "'")
            flash("Account '" + target["username"] + "' has been re-enabled.", "success")

    if incident_id is not None:
        return redirect(url_for("incident_detail", incident_id=incident_id))
    return redirect(url_for("users_page"))


@app.errorhandler(400)
def bad_request(error):
    return "Bad request: the security token is missing or invalid. Go back and reload the page.", 400


if __name__ == "__main__":
    # debug=False for the final demo: the debugger console must never be exposed.
    # Change it back to True while you are still editing the code.
    app.run(debug=False)