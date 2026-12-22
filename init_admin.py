import argparse
import re
import sqlite3
from getpass import getpass
from contextlib import closing
from werkzeug.security import generate_password_hash
from auth_store import DB, initialize
from auth_service import audit

def main():
    parser = argparse.ArgumentParser(
        description="Initialize the first RASD administrator"
    )
    parser.add_argument("username", nargs="?", default="admin")
    args = parser.parse_args()

    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", args.username):
        raise SystemExit("Invalid username")

    initialize()

    with closing(sqlite3.connect(DB)) as conn:
        if conn.execute(
            "SELECT 1 FROM users WHERE role='admin'"
        ).fetchone():
            print("Administrator already exists. No changes made.")
            return

    password = getpass("New administrator password: ")
    confirm = getpass("Confirm password: ")

    if password != confirm or not 15 <= len(password) <= 128:
        raise SystemExit("Invalid password or confirmation")

    hashed = generate_password_hash(password, method="scrypt")

    with closing(sqlite3.connect(DB)) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")

            if conn.execute(
                "SELECT 1 FROM users WHERE role='admin'"
            ).fetchone():
                raise SystemExit("Administrator already exists")

            conn.execute(
                "INSERT INTO users (username,password_hash,role) "
                "VALUES (?,?,'admin')",
                (args.username, hashed)
            )

            audit(conn, args.username, "ADMIN_INITIALIZED", None)

    print("RASD administrator initialized successfully.")

if __name__ == "__main__":
    main()
