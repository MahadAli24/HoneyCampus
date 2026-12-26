# 🍯 HoneyCampus

### A Simulated University Cyber Deception and Intrusion Monitoring System

An Information Security university project. **Educational prototype. All data is synthetic.**

---

## 1. Introduction

HoneyCampus is a small simulated university portal where students, faculty members and
administrators log in and use resources according to their role.

It adds a **cyber-deception** layer: fake "confidential" documents called **decoys** that look
real but contain only made-up data. Nobody has a legitimate reason to open them, so any
interaction is recorded, raises a security alert, and is shown to the administrator.

**Role-based access control (RBAC) prevents unauthorized access. HoneyCampus adds decoys to
detect suspicious exploration, including by an account that has already passed authentication
and is allowed to be logged in.** These are two different security mechanisms.

## 2. Project Objectives

- Build a role-based university portal for students, faculty and administrators.
- Show how deception (decoys) complements access control.
- Detect suspicious behaviour with simple, explainable rules (no machine learning).
- Give the administrator tools to investigate and manage security incidents.
- Apply AES-GCM, SHA-256, HMAC-SHA256 and password hashing in a working system.

## 3. Main Features

- Login and logout, salted password hashes, sessions with a 30-minute timeout, account status checks
- Backend role-based access control; denied attempts are logged
- Student portal: own academic records, exam schedule, student resources
- Faculty portal: exam schedule and faculty documents
- 5 monitored decoys mixed in with the real faculty documents
- Activity log of logins, failed logins, logouts, resource access, denied access, decoy
  interactions and administrator actions
- 3 detection rules that create alerts and incidents
- Administrator security dashboard (statistics, charts, alerts, incidents, users, logs)
- Incident workflow: open, under investigation, resolved, with notes and account disable/enable
- Live updates: admin tables refresh every 10 seconds; a disabled user is logged out within about 5 seconds
- Cryptography demo page: AES-256-GCM, SHA-256, HMAC-SHA256, password hashing
- Safe reset of demo data

## 4. Technology Stack

| Part                | Technology                                  |
| ------------------- | ------------------------------------------- |
| Backend             | Python, Flask                               |
| Database            | SQLite (Python's built-in `sqlite3`)        |
| Frontend            | HTML, CSS, Bootstrap 5, a little JavaScript |
| Passwords           | Werkzeug (PBKDF2-SHA256, salted)            |
| Hashing / integrity | `hashlib` (SHA-256), `hmac` (HMAC-SHA256)   |
| Encryption          | `cryptography` library (AES-256-GCM)        |

## 5. Folder Structure

```
HoneyCampus/
├── app.py               Flask routes, login, RBAC checks, decoy monitoring
├── database.py          SQLite tables, demo data, helper queries, activity logging
├── security.py          CSRF protection, AES-GCM, SHA-256, HMAC
├── detection.py         The three detection rules
├── admin_helpers.py     Queries for the administrator pages
├── reset_demo.py        Safe reset of demo data
├── requirements.txt
├── README.md
├── VIVA_GUIDE.md
├── .gitignore
├── database/            Created automatically (honeycampus.db)
├── templates/           HTML pages (base, login, dashboards, alerts, incidents, crypto demo, ...)
└── static/
    ├── css/             style.css, bootstrap.min.css
    └── js/              bootstrap.bundle.min.js
```

Created automatically on first run and **never uploaded to GitHub**:
`secret_key.txt`, `aes_key.txt`, `hmac_key.txt` and `database/honeycampus.db`.

## 6. Installation

1. Install **Python 3.9 or newer** (tick "Add Python to PATH" during installation).
2. Download or clone this project and open a terminal in the `HoneyCampus` folder.
3. Install the packages:

```
pip install -r requirements.txt
```

**Required packages:** `Flask` (this also installs Werkzeug) and `cryptography`.
`sqlite3`, `hashlib`, `hmac` and `secrets` are part of Python.

## 7. How to Run

```
python app.py
```

Open **http://127.0.0.1:5000** in your browser. On the first run the application creates the
database, the demo data and the three key files automatically.

## 8. Demonstration Accounts

These accounts are for demonstration only and contain synthetic data.

| Username   | Password      | Role          | Name           |
| ---------- | ------------- | ------------- | -------------- |
| `admin`    | `Admin@123`   | Administrator | Ayesha Malik   |
| `student1` | `Student@123` | Student       | Ali Raza       |
| `student2` | `Student@123` | Student       | Fatima Noor    |
| `faculty1` | `Faculty@123` | Faculty       | Dr. Imran Shah |
| `faculty2` | `Faculty@123` | Faculty       | Dr. Sana Iqbal |

## 9. How to Test Each Feature (Live Demonstration Script)

**Preparation (about 1 minute):** stop the app, run `python reset_demo.py` (type `YES`), then
`python app.py`. Use **two browser windows**: a normal window for student/faculty accounts, and an
**incognito window** logged in as `admin` with the Security Dashboard open (it updates by itself).

### Scenario 1: Normal student activity

1. Log in as `student1`.
2. Open **Academic Records**: only this student's own courses are shown.
3. Open **Exam Schedule** and **Student Resources**.

### Scenario 2: Role-based access control

1. Still as `student1`, type `http://127.0.0.1:5000/faculty-resources` in the address bar.
2. **Access Denied** appears. This is checked on the server, so hiding the link was not the protection.
3. In the admin window, open **Activity Logs**: an `ACCESS_DENIED` entry is recorded.

### Scenario 3: Cyber deception

1. Log out and log in as `faculty1`.
2. Open **Faculty Resources** (9 documents) and open **Grading Policy 2026** (a normal document).
3. Open **Faculty Salary Records** (a decoy). It looks like any other document and the user is not warned.
4. Within 10 seconds the admin dashboard shows a new **HIGH** alert and the decoy counters increase.

### Scenario 4: Incident investigation

1. As `admin`, click **Open** on the new alert.
2. Review the account, the decoy resource, the timestamp and the related activity.
3. Add a note and click **Mark under investigation**.
4. Click **Disable account**. The `faculty1` window is logged out within about 5 seconds.
5. Try to log in as `faculty1`: "This account is disabled."
6. Open **Activity Logs** to see the `ADMIN_ACTION` and `LOGIN_BLOCKED` entries, then **Mark resolved**.

### Scenario 5: Cryptography demonstration

1. Open **Crypto Demo**.
2. **AES-GCM:** click **Decrypt** on a record (ciphertext before, readable text after). Click **Tamper test**: decryption fails.
3. **SHA-256:** compare the two texts (different hashes). Click "Verify integrity of the stored records".
4. **HMAC:** verify an audit record (MATCH). Type a "pretend" description and verify again (MISMATCH).
5. Real tampering: run `python database.py tamper 5`, open **Activity Logs** (row 5 turns red, "Modified"),
   then run `python database.py untamper 5`.

### Optional: detection rules 2 and 3

- **Rule 2:** enter a wrong password for `student2` five times: a `FAILED_LOGINS` alert appears.
- **Rule 3:** as `student1`, open `/faculty-resources` three times: a `REPEATED_DENIED_ACCESS` alert appears.

## 10. The Decoy Mechanism

Five decoys are stored in the same `resources` table as normal documents, marked `is_decoy = 1`:

| Decoy                                | What it pretends to be                       |
| ------------------------------------ | -------------------------------------------- |
| Confidential Examination Papers      | Final term paper sets                        |
| Faculty Salary Records               | HR salary sheet                              |
| Restricted Student Database          | Student records export                       |
| Internal Administrative Reports      | Management reports                           |
| Faculty Portal Credentials (Archive) | Old login details (all fake and non-working) |

How it works:

1. **One route** (`/resource/<id>`) serves every document, normal or decoy.
2. The server first checks the user's role. Decoys are allowed only for the faculty role.
3. The `is_decoy` flag is stored in the database. The browser never says what is a decoy, so it cannot be skipped or faked.
4. If the flag is set, the server writes a `DECOY_ACCESS` log entry (user, resource, time) and runs Rule 1.
5. Rule 1 creates a high-priority alert and opens an incident for the administrator.
6. The page looks identical to a normal document, so the person is not warned.
7. Decoys are hidden from the admin's document lists, and the account is **never disabled automatically**.
   The administrator investigates and decides.

## 11. Detection Rules

Rules are simple counting with `if` statements. The limits are four numbers at the top of `detection.py`.

| Rule                      | Trigger                                         | Severity | Alert type               |
| ------------------------- | ----------------------------------------------- | -------- | ------------------------ |
| 1. Decoy interaction      | One decoy opened                                | High     | `DECOY_ACCESS`           |
| 2. Repeated failed logins | 5 failures on one account within 10 minutes     | Medium   | `FAILED_LOGINS`          |
| 3. Repeated denied access | 3 denied attempts by one user within 10 minutes | Medium   | `REPEATED_DENIED_ACCESS` |

**Avoiding duplicate alerts:** each event only runs its own rule, and a rule does not create a new
alert while the same user already has an unresolved alert of that type. Every event is still written
to the activity log.

## 12. Cryptography

| Mechanism                    | Used for                                                                              | Where                                         |
| ---------------------------- | ------------------------------------------------------------------------------------- | --------------------------------------------- |
| **AES-256-GCM**              | Confidential records are stored only as ciphertext. GCM also detects any modification | `secure_records` table, Crypto Demo           |
| **SHA-256**                  | A fingerprint of each record; verified after decryption                               | `secure_records.data_hash`, Crypto Demo       |
| **HMAC-SHA256**              | Signs every activity-log row, so edits made outside the app are detected              | `activity_logs.integrity_hmac`, Activity Logs |
| **PBKDF2-SHA256** (Werkzeug) | Password storage (salted, slow hash). No custom algorithm                             | `users.password_hash`                         |

**Keys:** the AES key and the HMAC key are random 256-bit values created on first run and stored in
`aes_key.txt` and `hmac_key.txt`, separate from the database and not in the source code. They are
listed in `.gitignore` so they are never uploaded. A different key is used for each job.
**Do not delete these files**: without `aes_key.txt` the encrypted records cannot be decrypted
(run `python reset_demo.py` to start fresh).

## 13. Other Security Measures

- Parameterized SQL queries (no SQL injection)
- CSRF token on every state-changing form
- Backend permission checks on every protected route; the account status is re-checked on every request
- Same error message for wrong username and wrong password
- Input validation and length limits; templates escape output (no script injection)
- HttpOnly and SameSite cookies, 30-minute session lifetime
- Administrator actions are written to the audit log

## 14. Resetting the Demo Data

Stop the app, then run:

```
python reset_demo.py
```

Type `YES` to confirm. Only the database file is deleted and recreated. Source code and keys are not touched.

## 15. Limitations

- This is an educational prototype, **not production-grade security**. All data is synthetic.
- Runs over plain HTTP on localhost only (no HTTPS) and is not deployed anywhere.
- The keys are plain files. A real system would use a key vault and rotate keys.
- HMAC detects **modified** log entries, not a deleted row (a gap in the `#` numbers would show it).
- Someone who steals both the database and the key files could decrypt records and forge signatures.
- The system **detects** failed-login attacks but does not lock the account.
- Failed logins for usernames that do not exist are logged but do not raise an alert.
- Pages open in a browser contact the server every 5 seconds, so an open tab keeps the session alive.
- No rate limiting, no two-factor authentication, no password reset feature.
