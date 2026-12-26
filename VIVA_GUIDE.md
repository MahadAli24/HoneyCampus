# HoneyCampus: Viva Guide

## 1. One-minute explanation

"HoneyCampus is a simulated university portal with three roles: student, faculty and administrator.
Role-based access control stops people opening what their role does not allow. But it cannot tell
whether a logged-in faculty member is behaving suspiciously, so we added decoys: fake confidential
documents mixed in with the real ones. Nobody needs them, so if someone opens one, the server records
it and raises a high-priority alert. The administrator then investigates and decides what to do. We also
use AES-GCM, SHA-256 and HMAC to protect confidential records and the audit log."

## 2. System workflow, step by step

1. **Login.** The user submits the form with a CSRF token. The password is checked against a salted PBKDF2 hash. The result is logged.
2. **Session.** Only the user ID is stored in a signed cookie. On every request the account is reloaded to confirm it is still active.
3. **Access control.** Each page checks the user's role in one permissions table. A denied attempt is logged.
4. **Portal.** Students see only their own records. Documents are served by one route.
5. **Decoy.** If a document has `is_decoy = 1`, the server logs `DECOY_ACCESS` and runs Rule 1.
6. **Detection.** After an event is logged, the matching rule counts recent events and creates an alert plus an incident if a limit is passed.
7. **Administrator.** The dashboard reads the same tables. The admin opens an incident, reviews the account and related activity, adds notes, and may disable the account.
8. **Audit and integrity.** Every action, including the admin's, is written to the activity log and signed with HMAC.
9. **Cryptography.** Confidential records are stored with AES-GCM. SHA-256 and HMAC detect modification.

## 3. What each file does

| File               | Job                                                                      |
| ------------------ | ------------------------------------------------------------------------ |
| `app.py`           | All routes, login and logout, the access-control checks, the decoy route |
| `database.py`      | Tables, demo data, queries, activity logging with HMAC signing           |
| `detection.py`     | The three rules                                                          |
| `security.py`      | CSRF, AES-GCM, SHA-256, HMAC                                             |
| `admin_helpers.py` | Queries used by the admin pages                                          |

## 4. Likely questions and short answers

**Why decoys if you already have RBAC?** RBAC only blocks what a role may not open. It cannot judge an
allowed user who explores things they have no reason to open. A decoy turns that exploration into a clear signal.

**How do you stop the decoy from being skipped or faked?** The `is_decoy` flag is in the database and every
document goes through one server route. The browser never decides.

**Why not disable the account automatically?** A person could open a decoy by accident. The administrator
reviews the evidence first.

**Why AES-GCM and not just AES?** GCM adds an authentication tag. If the ciphertext is changed, decryption
fails instead of returning wrong data. So it gives confidentiality and tamper detection.

**What is the nonce?** A random number used once for each encryption. It is not secret, so it is stored next to the ciphertext.

**SHA-256 vs HMAC?** Anyone can recompute SHA-256, so an attacker could fix the hash after editing data. HMAC
needs a secret key, so only the system can create a valid signature.

**Where are the keys?** In separate files, not in the code or the database, and excluded from GitHub.

**How are passwords stored?** Salted PBKDF2-SHA256 hashes from Werkzeug. We did not invent our own algorithm.

**How do you prevent SQL injection?** Every query uses `?` placeholders.

**What is CSRF and how did you stop it?** A malicious site tricking a logged-in user's browser into sending a
request. Every form carries a random token that must match the one in the session.

**How do you avoid duplicate alerts?** Each event runs only its own rule, and a rule skips creating an alert if
the same user already has an unresolved one of that type.

**Why is there a heartbeat?** Every 5 seconds the page asks whether the account is still active, so a disabled
user is logged out quickly without reloading pages that would record extra log entries.

**What are the limitations?** Prototype only: plain HTTP, keys in files, no account lockout, no rate limiting,
HMAC does not detect a deleted log row. All data is synthetic.

## 5. Tip

If you are asked to explain any code, start with the idea in one sentence ("this checks the role before the
page loads"), then point to the lines.
