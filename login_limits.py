WINDOW = 900
LOCK_TIME = 900

def scopes(username, ip):
    username = username.strip()[:100].lower()
    return [
        ("user:" + username, 5),
        ("ip:" + str(ip), 20)
    ]

def state(conn, scope):
    row = conn.execute(
        """SELECT failures, window_start, locked_until
           FROM login_limits WHERE scope = ?""",
        (scope,)
    ).fetchone()
    return tuple(row) if row else (0, 0, 0)

def check_wait(conn, username, ip, now):
    return max(
        0,
        *(state(conn, key)[2] - now
          for key, limit in scopes(username, ip))
    )

def record_failure(conn, username, ip, now):
    wait = check_wait(conn, username, ip, now)
    if wait:
        return wait, 0

    highest = 0

    for key, limit in scopes(username, ip):
        count, start, locked = state(conn, key)

        if now - start >= WINDOW or locked:
            count, start = 0, now

        count += 1
        highest = max(highest, count)
        locked = now + LOCK_TIME if count >= limit else 0

        conn.execute("""
            INSERT INTO login_limits
            (scope, failures, window_start, locked_until)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(scope) DO UPDATE SET
            failures = excluded.failures,
            window_start = excluded.window_start,
            locked_until = excluded.locked_until
        """, (key, count, start, locked))

    wait = check_wait(conn, username, ip, now)
    return wait, min(2, highest - 1)

def clear_account(conn, username):
    conn.execute(
        "DELETE FROM login_limits WHERE scope = ?",
        (scopes(username, "")[0][0],)
    )
