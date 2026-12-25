import secrets
import sqlite3
from contextlib import closing
from datetime import timedelta

from flask import (
    request, session, redirect, render_template,
    jsonify, abort, g
)

from flask import Flask, render_template, jsonify
import subprocess
import json

app = Flask(__name__)

from rasd_api import rasd
app.register_blueprint(rasd)

def get_alerts():
    containers = subprocess.check_output(
        ["docker", "ps", "-q", "--filter", "name=enterprise-ids"],
        text=True, timeout=5
    ).split()

    if len(containers) != 1:
        raise RuntimeError("IDS unavailable")

    output = subprocess.check_output(
        ["docker", "exec", containers[0],
         "tail", "-n", "2000", "/var/log/suricata/eve.json"],
        text=True, timeout=10
    )

    alerts = []

    for line in output.splitlines():
        try:
            event = json.loads(line)
            if event.get("event_type") == "alert":
                alert = event.get("alert", {})
                alerts.append({
                    "time": event.get("timestamp"),
                    "source": event.get("src_ip"),
                    "destination": event.get("dest_ip"),
                    "protocol": event.get("proto"),
                    "signature": alert.get("signature"),
                    "severity": alert.get("severity"),
                    "action": alert.get("action")
                })
        except json.JSONDecodeError:
            continue

    return alerts[::-1]

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/api/alerts")
def alerts_api():
    try:
        alerts = get_alerts()
        return jsonify({
            "status": "connected",
            "total": len(alerts),
            "alerts": alerts
        })
    except (subprocess.SubprocessError, OSError, RuntimeError):
        return jsonify({
            "status": "unavailable",
            "alerts": []
        }), 503


@app.route("/rasd")
def rasd_dashboard():
    return render_template("rasd.html")
from auth_store import DB, ROOT, initialize
from auth_service import authenticate, LoginThrottled
from mfa_service import is_mfa_enabled, verify_and_consume_otp
from mfa_service import generate_secret, encrypt_secret, decrypt_secret, generate_qr, confirm_mfa

initialize()

key_file = ROOT / "session.key"

if not key_file.exists():
    import os
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(secrets.token_bytes(32))

key_file.chmod(0o600)
key = key_file.read_bytes()

if len(key) != 32:
    raise RuntimeError("Invalid session key")

app.config.update(
    SECRET_KEY=key,
    SESSION_COOKIE_NAME="rasd_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    SESSION_REFRESH_EACH_REQUEST=False,
    MAX_CONTENT_LENGTH=1024 * 1024
)

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

@app.before_request
def protect_routes():
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        token = request.form.get("csrf_token", "")
        expected = session.get("csrf")

        if not expected or not secrets.compare_digest(
            token.encode(), expected.encode()
        ):
            abort(403)

    if request.endpoint in ("login", "static", "forgot_password"):
        return

    uid = session.get("uid")
    user = None

    if uid is not None:
        with closing(sqlite3.connect(DB)) as conn:
            conn.row_factory = sqlite3.Row
            user = conn.execute(
                """SELECT id, username, role, auth_version FROM users
                   WHERE id = ? AND active = 1""",
                (uid,)
            ).fetchone()

    if user is None or session.get("auth_version") != user["auth_version"]:
        if uid is not None:
            session.clear()

        if request.path.startswith("/api/"):
            return jsonify({
                "error": "Authentication required"
            }), 401

        return redirect("/login")

    g.user = dict(user)

    if not request.path.startswith("/api/"):
        session.modified = True

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"

    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"

    return response

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        try:
            user = authenticate(
                username, password, request.remote_addr,
                request.form.get("otp", "")
            )
        except LoginThrottled as exc:
            minutes = max(1, (exc.retry_after + 59) // 60)
            return render_template(
                "login.html",
                csrf_token=csrf_token(),
                error=f"تم إيقاف محاولات تسجيل الدخول مؤقتًا. حاول بعد {minutes} دقيقة."
            ), 429, {"Retry-After": str(exc.retry_after)}

        if user:
            session.clear()
            session.permanent = True
            session["uid"] = user["id"]
            session["auth_version"] = user["auth_version"]
            session["welcome"] = True
            csrf_token()
            return redirect("/rasd")

        error = "اسم المستخدم أو كلمة المرور غير صحيحة"

    return render_template(
        "login.html",
        csrf_token=csrf_token(),
        error=error
    ), 401 if error else 200

@app.post("/logout")
def logout():
    with closing(sqlite3.connect(DB)) as conn:
        conn.execute(
            """INSERT INTO audit_log
               (username, action, ip_address)
               VALUES (?, ?, ?)""",
            (g.user["username"], "LOGOUT", request.remote_addr)
        )
        conn.commit()

    session.clear()
    return redirect("/login")


from reset_service import reset_password
from time import time

def reserve_reset_attempt(ip):
    scope = "reset-ip:" + str(ip)

    with closing(sqlite3.connect(DB, timeout=10)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        now = int(time())

        row = conn.execute(
            "SELECT failures, window_start FROM login_limits WHERE scope=?",
            (scope,)
        ).fetchone()

        if row and now < row[1] + 900:
            count, start = row
            if count >= 10:
                return max(1, start + 900 - now)
        else:
            count, start = 0, now

        conn.execute(
            "INSERT OR REPLACE INTO login_limits VALUES (?,?,?,?)",
            (scope, count + 1, start, 0)
        )
        conn.commit()
        return 0

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    error = None
    status = 200

    if request.method == "POST":
        wait = reserve_reset_attempt(request.remote_addr)

        if wait:
            return render_template(
                "reset.html",
                csrf_token=csrf_token(),
                error="تم تجاوز حد طلبات الاستعادة. حاول لاحقًا."
            ), 429, {"Retry-After": str(wait)}

        username = request.form.get("username", "")
        token = request.form.get("token", "")
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        status = 400

        if not 15 <= len(password) <= 128:
            error = "كلمة المرور يجب أن تكون بين 15 و128 خانة."
        elif password != confirm:
            error = "كلمتا المرور غير متطابقتين."
        elif reset_password(
            username, token, password, request.remote_addr
        ):
            session.clear()
            session["password_reset_done"] = True
            return redirect("/login", code=303)
        else:
            error = "رمز الاستعادة غير صالح أو انتهت صلاحيته."

    return render_template(
        "reset.html",
        csrf_token=csrf_token(),
        error=error
    ), status


from functools import wraps
from flask import g, jsonify

def require_admin(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = getattr(g, "user", None)

        if user is None:
            return jsonify(error="Unauthorized"), 401

        if user["role"] != "admin":
            return jsonify(error="Forbidden"), 403

        return view(*args, **kwargs)

    return wrapped


def read_audit_events():
    with closing(sqlite3.connect(DB, timeout=10)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT username, action, ip_address, timestamp "
            "FROM audit_log ORDER BY id DESC LIMIT 100"
        ).fetchall()

    return [dict(row) for row in rows]


@app.route("/api/admin/audit", methods=["GET"])
@require_admin
def admin_audit():
    return jsonify(events=read_audit_events())


@app.route("/admin/audit")
@require_admin
def audit_page():
    return render_template("audit.html", events=read_audit_events())



def read_users():
    with closing(sqlite3.connect(DB, timeout=10)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, username, role, active, "
            "created_at, last_login FROM users "
            "ORDER BY id"
        ).fetchall()

    return [dict(row) for row in rows]


@app.route("/api/admin/users", methods=["GET"])
@require_admin
def admin_users():
    return jsonify(users=read_users())


import re
import secrets
from flask import flash
from werkzeug.security import generate_password_hash, check_password_hash
from auth_service import audit
from login_limits import check_wait, record_failure, clear_account


@app.route("/admin/users/create", methods=["POST"])
@require_admin
def create_analyst():
    username = request.form.get("username", "").strip()

    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
        flash("اسم المستخدم غير صالح.", "error")
        return redirect("/admin/users", code=303)

    hashed = generate_password_hash(
        secrets.token_urlsafe(48), method="scrypt"
    )

    try:
        with closing(sqlite3.connect(DB, timeout=10)) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO users "
                    "(username,password_hash,role,active) "
                    "VALUES (?,?,'analyst',1)",
                    (username, hashed)
                )
                audit(conn, g.user["username"],
                      "USER_CREATED:" + username,
                      request.remote_addr)
    except sqlite3.IntegrityError:
        flash("تعذر إنشاء الحساب. تحقق من اسم المستخدم.", "error")
        return redirect("/admin/users", code=303)

    flash("تم إنشاء الحساب. أصدر رمز استعادة للمستخدم.", "success")
    return redirect("/admin/users", code=303)


@app.route("/admin/users/<int:user_id>/status", methods=["POST"])
@require_admin
def change_user_status(user_id):
    active = request.form.get("active")

    if active not in ("0", "1"):
        return jsonify(error="Invalid status"), 400

    active = int(active)

    with closing(sqlite3.connect(DB, timeout=10)) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")

            user = conn.execute(
                "SELECT username,role,active FROM users WHERE id=?",
                (user_id,)
            ).fetchone()

            if user is None:
                return jsonify(error="Not found"), 404

            if user[1] != "analyst":
                return jsonify(error="Protected account"), 403

            if user[2] != active:
                conn.execute(
                    "UPDATE users SET active=?, "
                    "auth_version=auth_version+1 WHERE id=?",
                    (active, user_id)
                )

                if not active:
                    conn.execute(
                        "DELETE FROM password_reset_tokens WHERE user_id=?",
                        (user_id,)
                    )

                action = "USER_ENABLED:" if active else "USER_DISABLED:"

                audit(conn, g.user["username"],
                      action + user[0], request.remote_addr)

    flash("تم تحديث حالة الحساب.", "success")
    return redirect("/admin/users", code=303)


@app.route("/admin/users")
@require_admin
def users_page():
    return render_template(
        "users.html",
        users=read_users(),
        csrf_token=csrf_token()
    )


@app.get("/security/mfa")
def mfa_settings():
    with closing(sqlite3.connect(DB)) as conn:
        enabled = is_mfa_enabled(conn, g.user["id"])
        pending = conn.execute(
            "SELECT 1 FROM user_mfa WHERE user_id=? AND enabled=0",
            (g.user["id"],)
        ).fetchone() is not None

    return render_template(
        "mfa.html",
        enabled=enabled,
        pending=pending,
        csrf_token=csrf_token()
    )


@app.post("/security/mfa/setup")
def mfa_setup():
    uid = g.user["id"]

    with closing(sqlite3.connect(DB, timeout=10)) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")

            if is_mfa_enabled(conn, uid):
                abort(409)

            username, ip = mfa_limit_identity()
            now = int(time())

            wait = check_wait(conn, username, ip, now)
            if wait:
                return "Too many attempts", 429, {
                    "Retry-After": str(wait)
                }

            row = conn.execute(
                "SELECT password_hash FROM users WHERE id=? AND active=1",
                (uid,)
            ).fetchone()

            password = request.form.get("password", "")

            if not row or not check_password_hash(row[0], password):
                wait, _ = record_failure(conn, username, ip, now)
                audit(conn, g.user["username"],
                      "MFA_SETUP_FAILED", request.remote_addr)
                conn.commit()

                if wait:
                    return "Too many attempts", 429, {
                        "Retry-After": str(wait)
                    }

                abort(403)

            secret = generate_secret()

            conn.execute(
                """INSERT INTO user_mfa
                   (user_id, secret_encrypted, enabled)
                   VALUES (?, ?, 0)
                   ON CONFLICT(user_id) DO UPDATE SET
                   secret_encrypted=excluded.secret_encrypted,
                   last_used_step=-1
                   WHERE user_mfa.enabled=0""",
                (uid, encrypt_secret(secret))
            )

    return redirect("/security/mfa", code=303)


@app.get("/security/mfa/qr")
def mfa_qr():
    with closing(sqlite3.connect(DB)) as conn:
        row = conn.execute(
            """SELECT secret_encrypted
               FROM user_mfa
               WHERE user_id=? AND enabled=0""",
            (g.user["id"],)
        ).fetchone()

    if not row:
        abort(404)

    secret = decrypt_secret(row[0])
    image = generate_qr(g.user["username"], secret)

    return app.response_class(
        image,
        mimetype="image/png",
        headers={"Cache-Control": "no-store"}
    )


@app.post("/security/mfa/confirm")
def mfa_confirm():
    uid = g.user["id"]
    code = request.form.get("otp", "").strip()

    with closing(sqlite3.connect(DB, timeout=10)) as conn:
        with conn:
            conn.execute("BEGIN IMMEDIATE")

            username, ip = mfa_limit_identity()
            now = int(time())

            wait = check_wait(conn, username, ip, now)
            if wait:
                return "Too many attempts", 429, {
                    "Retry-After": str(wait)
                }

            if not confirm_mfa(conn, uid, code):
                wait, delay = record_failure(
                    conn, username, ip, now
                )
                audit(conn, g.user["username"],
                      "MFA_CONFIRM_FAILED", request.remote_addr)
                conn.commit()

                if wait:
                    return "Too many attempts", 429, {
                        "Retry-After": str(wait)
                    }

                abort(400)

            clear_account(conn, username)

            audit(conn, g.user["username"],
                  "MFA_ENABLED", request.remote_addr)

    session.clear()
    return redirect("/login", code=303)


def mfa_limit_identity():
    return (
        "mfa:" + str(g.user["id"]),
        "mfa:" + str(request.remote_addr)
    )
