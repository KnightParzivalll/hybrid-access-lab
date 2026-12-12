import hmac
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from common import otp, serve

db = sqlite3.connect("/control/rights.db", check_same_thread=False)
db.row_factory = sqlite3.Row
db.executescript("""
    CREATE TABLE IF NOT EXISTS usr(n PRIMARY KEY, active DEFAULT 1);
    CREATE TABLE IF NOT EXISTS session(s PRIMARY KEY, u, device);
    CREATE TABLE IF NOT EXISTS grant_(
        id PRIMARY KEY, u, reason, resource, action, state, duration, end REAL
    );
    CREATE TABLE IF NOT EXISTS events(t INTEGER, kind, actor, ref);
""")
users = json.loads(Path("/control/users").read_text())
lock = threading.Lock()
with db:
    db.executemany("INSERT OR IGNORE INTO usr(n) VALUES (?)", [(n,) for n in users])


def fetch_one(query, *args):
    return db.execute(query, args).fetchone()


def record_event(kind, username, reference):
    timestamp = time.time_ns()
    db.execute(
        "INSERT INTO events VALUES(?,?,?,?)", (timestamp, kind, username, reference)
    )
    return timestamp


def require(condition):
    if not condition:
        raise PermissionError


def api(handler, path, payload):
    require(
        hmac.compare_digest(
            handler.headers.get("Authorization", ""), Path("/control/token").read_text()
        )
    )
    if path == "/health":
        return (200, {})
    with lock, db:
        device = payload["device"]
        require(device in ("office", "remote"))
        if path == "/login":
            return login(payload, device)
        return authorized_request(path, payload, device)


def login(payload, device):
    username = payload["u"]
    require(
        username in users and fetch_one("SELECT active FROM usr WHERE n=?", username)[0]
    )
    password, seed = users[username]
    require(
        hmac.compare_digest(payload["pw"], password)
        and any(hmac.compare_digest(payload["otp"], otp(seed, i)) for i in (-1, 0, 1))
    )
    session_id = secrets.token_urlsafe()
    db.execute("INSERT INTO session VALUES(?,?,?)", (session_id, username, device))
    record_event("login", username, device)
    return (200, {"s": session_id})


def authorized_request(path, payload, device):
    row = fetch_one(
        "SELECT u FROM session JOIN usr ON usr.n=session.u WHERE s=? AND device=? AND active=1",
        payload["s"],
        device,
    )
    require(row)
    username = row[0]
    if path == "/web":
        require(
            payload["project"]
            in {"devA": ["A"], "design": ["A"], "devB": ["B"]}.get(username, [])
        )
        return (200, {})
    if path == "/request":
        return create_grant(payload, username)
    if path in ("/approve", "/reject", "/revoke", "/check"):
        return manage_grant(path, payload, username)
    if path in ("/block", "/unblock"):
        return set_account_status(path, payload, username)
    raise PermissionError


def create_grant(payload, username):
    require(
        username == "devA"
        and payload["resource"] == "prodA"
        and (payload["action"] == "read")
        and (1 <= payload["duration"] <= 60)
        and payload["reason"].strip()
    )
    grant_id = secrets.token_hex(10)
    db.execute(
        "INSERT INTO grant_ VALUES(?,?,?,?,?,?,?,0)",
        (
            grant_id,
            username,
            payload["reason"],
            "prodA",
            "read",
            "pending",
            payload["duration"],
        ),
    )
    record_event("request", username, grant_id)
    return (200, {"id": grant_id})


def manage_grant(path, payload, username):
    grant = fetch_one("SELECT * FROM grant_ WHERE id=?", payload["id"])
    require(grant)
    if path == "/check":
        require(
            grant["u"] == username
            and grant["state"] == "active"
            and (time.time() < grant["end"])
            and (payload.get("action") == "read")
        )
        return (200, {"end": grant["end"]})
    require(username == "engineer" and grant["u"] != username)
    if path in ("/approve", "/reject"):
        require(grant["state"] == "pending")
        state = "active" if path == "/approve" else "rejected"
        end = time.time() + grant["duration"]
        db.execute(
            "UPDATE grant_ SET state=?,end=? WHERE id=?", (state, end, payload["id"])
        )
    else:
        require(grant["state"] == "active")
        db.execute("UPDATE grant_ SET state='revoked' WHERE id=?", (payload["id"],))
        end = grant["end"]
    return (200, {"t_ns": record_event(path, username, payload["id"]), "end": end})


def set_account_status(path, payload, username):
    require(
        username == "admin"
        and payload["target"] in users
        and (payload["target"] != "admin")
    )
    target = payload["target"]
    db.execute("UPDATE usr SET active=? WHERE n=?", (int(path == "/unblock"), target))
    if path == "/block":
        db.execute("DELETE FROM session WHERE u=?", (target,))
        db.execute(
            "UPDATE grant_ SET state='revoked' WHERE u=? AND state IN ('active','pending')",
            (target,),
        )
    return (200, {"t_ns": record_event(path, username, target)})


serve(8000, api)
