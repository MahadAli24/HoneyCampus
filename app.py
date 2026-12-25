# app.py
# Main Flask application: login, logout, sessions and role-based access control.

import os
import secrets
from datetime import timedelta
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, g
from werkzeug.security import check_password_hash

from database import init_db, get_user_by_username, get_user_by_id, log_activity
from security import get_csrf_token, check_csrf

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

# Create the database and demo users if they do not exist yet
init_db()


# ---------------------------------------------------------------
# ROLE-BASED ACCESS CONTROL (RBAC)
# One simple table: which roles may use which resource.
# To change who can access what, edit only this dictionary.
# ---------------------------------------------------------------
PERMISSIONS = {
    "student_dashboard":   ["student"],
    "faculty_dashboard":   ["faculty"],
    "own_records":         ["student", "admin"],
    "exam_schedule":       ["student", "faculty", "admin"],
    "faculty_resources":   ["faculty", "admin"],
    "security_dashboard":  ["admin"],
    "incident_management": ["admin"],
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
                # Phase 4 will call the "repeated denied access" detection rule here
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
# DASHBOARDS AND PLACEHOLDER PAGES
# The placeholder pages prove RBAC works. Phase 3 adds the real content.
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


@app.route("/admin")
@login_required
@permission_required("security_dashboard")
def admin_dashboard():
    return render_template("admin_dashboard.html")


@app.route("/academic-records")
@login_required
@permission_required("own_records")
def academic_records():
    return render_template("stub.html", title="Academic Records",
                           message="Access granted. The real records are added in Phase 3.")


@app.route("/exam-schedule")
@login_required
@permission_required("exam_schedule")
def exam_schedule():
    return render_template("stub.html", title="Examination Schedule",
                           message="Access granted. The real schedule is added in Phase 3.")


@app.route("/faculty-resources")
@login_required
@permission_required("faculty_resources")
def faculty_resources():
    return render_template("stub.html", title="Faculty Resources",
                           message="Access granted. The real documents are added in Phase 3.")


@app.route("/incidents")
@login_required
@permission_required("incident_management")
def incidents():
    return render_template("stub.html", title="Incidents",
                           message="Access granted. Incident management is built in Phase 5.")


@app.errorhandler(400)
def bad_request(error):
    return "Bad request: the security token is missing or invalid. Go back and reload the page.", 400


if __name__ == "__main__":
    # debug=True is convenient while developing. We turn it off for the final demo.
    app.run(debug=True)