import os
import sys
import sqlite3
import secrets
import tempfile
from pathlib import Path
from unittest.mock import patch
from werkzeug.security import check_password_hash

with tempfile.TemporaryDirectory() as tmp:
    with patch.dict(os.environ, {"HOME": tmp}):
        import init_admin

        assert Path(init_admin.DB).resolve().is_relative_to(
            Path(tmp).resolve()
        )

        password = secrets.token_urlsafe(24)

        with patch.object(sys, "argv", ["init_admin.py", "qaadmin"]):
            with patch.object(
                init_admin, "getpass", side_effect=[password, password]
            ):
                init_admin.main()

            with patch.object(
                init_admin, "getpass", side_effect=AssertionError
            ):
                init_admin.main()

        with sqlite3.connect(init_admin.DB) as conn:
            rows = conn.execute(
                "SELECT username,password_hash,role FROM users"
            ).fetchall()

        assert len(rows) == 1
        assert rows[0][0] == "qaadmin"
        assert rows[0][2] == "admin"
        assert check_password_hash(rows[0][1], password)

        print("First administrator creation: PASS")
        print("Existing administrator protection: PASS")

print("RASD BOOTSTRAP TEST: SUCCESS")
