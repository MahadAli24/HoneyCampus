# reset_demo.py
# Safely resets the demo data: deletes ONLY the database file and recreates it
# with fresh demo users, documents, grades and encrypted records.
# It does NOT touch your source code, templates or key files.
#
# Before running: stop the app (press Ctrl+C in the terminal where it is running).
#   python reset_demo.py

import os
from database import DB_PATH, init_db


def main():
    print("This will DELETE the demo database and recreate it with fresh demo data.")
    print("All alerts, incidents and activity logs will be erased.")
    print("Your source code and key files are NOT touched.")
    print("Database file:", DB_PATH)

    answer = input("Type YES to continue: ")
    if answer.strip() != "YES":
        print("Cancelled. Nothing was changed.")
        return

    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)      # only this one file is deleted

    init_db()                   # creates tables, demo users, documents, grades, encrypted records
    print("Done. Demo data has been reset. Log in with the accounts listed in README.md.")


if __name__ == "__main__":
    main()