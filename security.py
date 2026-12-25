# security.py
# Security helper functions.
# Phase 2: CSRF protection. Phase 6 will add AES, SHA-256 and HMAC here.

import secrets
from flask import session, request, abort


def get_csrf_token():
    """Return this user's CSRF token, creating a random one if needed.
    The token is stored in the session and placed in a hidden field of every form."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


def check_csrf():
    """Call this at the start of every route that changes something (POST).
    A malicious website cannot guess our token, so a forged request is rejected."""
    sent_token = request.form.get("csrf_token", "")
    real_token = session.get("csrf_token", "")
    # compare_digest is a safe way to compare secrets
    if not real_token or not secrets.compare_digest(sent_token.encode(), real_token.encode()):
        abort(400)  