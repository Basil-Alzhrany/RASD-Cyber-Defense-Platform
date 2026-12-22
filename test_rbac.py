import sqlite3
import tempfile
import secrets
from pathlib import Path
from werkzeug.security import generate_password_hash
import secure_app
import auth_service
from auth_store import DB

with tempfile.TemporaryDirectory() as tmp:
    db = Path(tmp) / "test.sqlite3"

    with sqlite3.connect(DB) as source:
        schema = source.execute(
            "SELECT sql FROM sqlite_master "
            "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()

    password = secrets.token_urlsafe(24)

    with sqlite3.connect(db) as conn:
        for (sql,) in schema:
            conn.execute(sql)

        for name, role in [
            ("qaadmin", "admin"),
            ("qaanalyst", "analyst")
        ]:
            conn.execute(
                "INSERT INTO users "
                "(username,password_hash,role) VALUES (?,?,?)",
                (name, generate_password_hash(password), role)
            )

    secure_app.DB = db
    auth_service.DB = db
    app = secure_app.app
    app.config["TESTING"] = True

    def login(name):
        client = app.test_client()
        client.get("/login")

        with client.session_transaction() as s:
            token = s["csrf"]

        r = client.post("/login", data={
            "username": name,
            "password": password,
            "csrf_token": token
        })
        assert r.status_code == 302
        return client

    path = "/api/admin/audit"

    assert app.test_client().get(path).status_code == 401
    print("Anonymous access: PASS")

    admin = login("qaadmin")
    assert admin.get(path).status_code == 200
    print("Administrator access: PASS")

    analyst = login("qaanalyst")
    assert analyst.get("/rasd").status_code == 200
    print("Analyst dashboard: PASS")

    assert analyst.get(path).status_code == 403
    print("Analyst restriction: PASS")


    page = "/admin/audit"
    link = b'id="rasd-audit-link"'

    assert app.test_client().get(page).status_code == 302
    print("Anonymous page protection: PASS")

    r = admin.get(page)
    assert r.status_code == 200
    assert b"LOGIN_SUCCESS" in r.data
    print("Audit page access: PASS")

    assert link in admin.get("/rasd").data
    print("Administrator button: PASS")

    assert link not in analyst.get("/rasd").data
    print("Analyst button hidden: PASS")

    assert analyst.get(page).status_code == 403
    print("Direct access restriction: PASS")


    page = "/admin/users"
    api = "/api/admin/users"
    create = page + "/create"
    link = b'id="rasd-users-link"'

    assert admin.get(page).status_code == 200
    assert link in admin.get("/rasd").data
    assert link not in analyst.get("/rasd").data
    assert analyst.get(page).status_code == 403
    assert analyst.get(api).status_code == 403
    assert app.test_client().get(api).status_code == 401
    print("User management access: PASS")

    def users():
        return admin.get(api).get_json()["users"]

    def submit(client, path, **data):
        with client.session_transaction() as s:
            data["csrf_token"] = s["csrf"]
        return client.post(path, data=data)

    assert all("password_hash" not in u for u in users())
    print("Password hash protection: PASS")

    assert admin.post(create).status_code == 403
    print("Management CSRF protection: PASS")

    assert submit(analyst, create, username="blocked").status_code == 403
    print("Unauthorized creation: PASS")

    assert submit(admin, create, username="newanalyst").status_code == 303

    created = next(u for u in users() if u["username"] == "newanalyst")
    assert created["role"] == "analyst"
    assert created["active"] == 1
    print("Analyst creation: PASS")

    count = len(users())
    assert submit(admin, create, username="newanalyst").status_code == 303
    assert len(users()) == count
    print("Duplicate prevention: PASS")

    manager = next(u for u in users() if u["username"] == "qaadmin")
    target = next(u for u in users() if u["username"] == "qaanalyst")

    admin_path = page + f"/{manager['id']}/status"
    target_path = page + f"/{target['id']}/status"

    assert submit(admin, admin_path, active="0").status_code == 403
    print("Administrator protection: PASS")

    assert submit(analyst, target_path, active="0").status_code == 403

    import reset_service
    reset_service.DB = db
    assert reset_service.issue_reset("qaanalyst")

    assert submit(admin, target_path, active="0").status_code == 303
    assert analyst.get("/api/incidents").status_code == 401

    with sqlite3.connect(db) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM password_reset_tokens WHERE user_id=?",
            (target["id"],)
        ).fetchone()[0] == 0

    print("Account disable and session revocation: PASS")

    assert submit(admin, target_path, active="1").status_code == 303
    assert login("qaanalyst").get("/rasd").status_code == 200
    print("Account reactivation: PASS")

    print("User management: PASS")

print("RASD RBAC TEST: SUCCESS")
