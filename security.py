# security.py
# Security helper functions:
#   - CSRF protection (Phase 2)
#   - AES-256-GCM encryption, SHA-256 hashing and HMAC-SHA256 signing (Phase 6)

import os
import hmac
import hashlib
import secrets

from flask import session, request, abort
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------
# KEYS
# Keys are NOT written in the source code and NOT stored in the database.
# Each one lives in its own file (listed in .gitignore, so it is never uploaded
# to GitHub). The first time the app runs, a random key is created.
# We use a different key for each job (encryption vs signing).
# ---------------------------------------------------------------
def load_key(filename):
    path = os.path.join(BASE_DIR, filename)
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))   # 32 random bytes = 256 bits
    with open(path, "r") as f:
        return bytes.fromhex(f.read().strip())


AES_KEY = load_key("aes_key.txt")      # used only for AES encryption
HMAC_KEY = load_key("hmac_key.txt")    # used only for signing audit logs


# ---------------------------------------------------------------
# CSRF PROTECTION (Phase 2)
# ---------------------------------------------------------------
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


# ---------------------------------------------------------------
# AES-256-GCM ENCRYPTION (confidentiality + tamper detection)
# AES is a "symmetric" cipher: the same key encrypts and decrypts.
# GCM mode also adds an authentication tag, so if even one bit of the
# encrypted data is changed, decryption FAILS instead of giving wrong text.
# ---------------------------------------------------------------
def encrypt_text(plain_text):
    """Encrypt text. Returns 'nonce:ciphertext' (both written in hex).
    The nonce is a random number that must be different for every encryption.
    It is not secret, so we store it next to the ciphertext."""
    nonce = secrets.token_bytes(12)
    cipher_bytes = AESGCM(AES_KEY).encrypt(nonce, plain_text.encode("utf-8"), None)
    return nonce.hex() + ":" + cipher_bytes.hex()


def decrypt_text(stored_text):
    """Decrypt text made by encrypt_text.
    Returns None if it fails (data was modified, or the key is wrong)."""
    try:
        nonce_hex, cipher_hex = stored_text.split(":")
        plain_bytes = AESGCM(AES_KEY).decrypt(bytes.fromhex(nonce_hex), bytes.fromhex(cipher_hex), None)
        return plain_bytes.decode("utf-8")
    except (ValueError, InvalidTag):
        return None


def tamper_with(stored_text):
    """DEMO ONLY: change one character of the ciphertext, like an attacker would."""
    nonce_hex, cipher_hex = stored_text.split(":")
    new_first = "0" if cipher_hex[0] != "0" else "1"
    return nonce_hex + ":" + new_first + cipher_hex[1:]


# ---------------------------------------------------------------
# SHA-256 (integrity: a "fingerprint" of data)
# The same text always gives the same hash. Change ONE character and the hash
# becomes completely different. A hash cannot be turned back into the text.
# ---------------------------------------------------------------
def sha256_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_matches(text, expected_hash):
    """True if the text still produces the hash we saved earlier."""
    return signatures_match(sha256_hash(text), expected_hash)


# ---------------------------------------------------------------
# HMAC-SHA256 (integrity + authenticity: a hash that needs a SECRET KEY)
# Anyone can calculate a SHA-256 hash, so an attacker who edits a record could
# also fix its hash. Only someone with HMAC_KEY can calculate a valid HMAC.
# We sign every audit log entry, so any later edit can be detected.
# ---------------------------------------------------------------
def make_log_signature(log_id, user_id, activity_type, description, resource_id, timestamp):
    """Calculate the HMAC of one audit log entry."""
    message = f"{log_id}|{user_id}|{activity_type}|{description}|{resource_id}|{timestamp}"
    return hmac.new(HMAC_KEY, message.encode("utf-8"), hashlib.sha256).hexdigest()


def signatures_match(first, second):
    """Safe comparison of two hex strings."""
    return secrets.compare_digest(first.encode(), second.encode())


def verify_log_row(row):
    """True if this log row has a signature and it matches its current contents.
    A missing or wrong signature means the record cannot be trusted."""
    if row["integrity_hmac"] is None:
        return False
    expected = make_log_signature(
        row["id"], row["user_id"], row["activity_type"],
        row["description"], row["resource_id"], row["timestamp"],
    )
    return signatures_match(expected, row["integrity_hmac"])