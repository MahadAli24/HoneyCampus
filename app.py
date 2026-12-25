# app.py
# Main Flask application. In Phase 1 it only shows a status page.

import os
import secrets
from flask import Flask, render_template
from database import init_db, get_connection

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

# Create the database and demo users if they do not exist yet
init_db()


@app.route("/")
def home():
    conn = get_connection()
    users = conn.execute(
        "SELECT id, username, full_name, role, status FROM users ORDER BY id"
    ).fetchall()
    tables = conn.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    conn.close()
    return render_template("home.html", users=users, tables=tables)


if __name__ == "__main__":
    app.run(debug=True)