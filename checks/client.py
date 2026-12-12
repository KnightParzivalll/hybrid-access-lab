import json
import random
import ssl
import sys
import time
from pathlib import Path

from common import call, otp

users = json.loads(Path("/client/users").read_text())


def tls(folder="/client"):
    context = ssl.create_default_context(cafile=folder + "/ca")
    context.load_cert_chain(folder + "/cert", folder + "/key")
    return context


ctx = tls()


def gateway_request(path, data, expected=200, context=None):
    status, response = call(
        "https://gw:8443/" + path, data, ctx if context is None else context
    )
    if status != expected:
        raise AssertionError(f"{path}: HTTP {status}, ожидался {expected}")
    return response


def login(username, **extra):
    return gateway_request(
        "login",
        {
            "u": username,
            "pw": users[username][0],
            "otp": otp(users[username][1]),
            **extra,
        },
    )["s"]


def record(**fields):
    print(json.dumps(fields), flush=True)


def matrix():
    for username in users:
        session_id = login(username)
        for project in ("A", "B"):
            allowed = (
                username in ("devA", "design")
                and project == "A"
                or (username == "devB" and project == "B")
            )
            response = gateway_request(
                "web", {"s": session_id, "project": project}, 200 if allowed else 403
            )
            print(
                f"{username} → тест {project}: HTTP {200 if allowed else 403}",
                file=sys.stderr,
            )
            if allowed:
                assert response["project"] == project
            record(
                case="web",
                user=username,
                project=project,
                status=200 if allowed else 403,
            )
        gateway_request("open", {"s": session_id, "id": "no-grant"}, 403)
        record(case="prod_without_grant", user=username, status=403)
        if username != "admin":
            gateway_request("block", {"s": session_id, "target": "devA"}, 403)
            record(case="block_other", user=username, status=403)
        request_data = {
            "s": session_id,
            "resource": "prodA",
            "action": "read",
            "duration": 45,
            "reason": "test incident",
        }
        if username != "devA":
            gateway_request("request", request_data, 403)
            record(case="request", user=username, status=403)
    gateway_request("login", {"u": "devA", "pw": users["devA"][0], "otp": "wrong"}, 403)
    record(case="wrong_factor", status=403)
    if Path("/unknown/cert").exists():
        gateway_request(
            "login",
            {"u": "devA", "pw": users["devA"][0], "otp": otp(users["devA"][1])},
            403,
            tls("/unknown"),
        )
        record(case="unregistered_device", status=403)


def request_access(developer, seconds):
    return gateway_request(
        "request",
        {
            "s": developer,
            "resource": "prodA",
            "action": "read",
            "duration": seconds,
            "reason": "read incident log",
        },
    )["id"]


def check_rejected_request(developer, engineer):
    grant_id = request_access(developer, 45)
    for username in ("devA", "devB", "design", "admin"):
        gateway_request("approve", {"s": login(username), "id": grant_id}, 403)
        record(case="approve_other", user=username, status=403)
    gateway_request("open", {"s": developer, "id": grant_id}, 403)
    gateway_request("reject", {"s": engineer, "id": grant_id})
    gateway_request("open", {"s": developer, "id": grant_id}, 403)
    record(case="pending_and_rejected", status=403)


def end_access(kind, expires_at, grant_id, engineer, admin):
    if kind == "expiry":
        time.sleep(max(0, expires_at - time.time()) + 0.02)
        return round(expires_at * 1_000_000_000)
    if kind == "block":
        return gateway_request("block", {"s": admin, "target": "devA"})["t_ns"]
    return gateway_request("revoke", {"s": engineer, "id": grant_id})["t_ns"]


def scenarios():
    developer, engineer, admin = [
        login(username) for username in ("devA", "engineer", "admin")
    ]

    check_rejected_request(developer, engineer)

    randomizer = random.Random(310)
    for i, kind in enumerate(["revoke"] * 12 + ["expiry", "block"]):
        grant_id = request_access(developer, 3 if kind == "expiry" else 45)
        approved = gateway_request("approve", {"s": engineer, "id": grant_id})
        opened = gateway_request("open", {"s": developer, "id": grant_id})
        ssh_id = opened["sid"]
        probe = {"s": developer, "sid": ssh_id, "action": "read"}
        assert gateway_request("read", probe)["record"].startswith("DIAG " + ssh_id)
        gateway_request("read", {**probe, "action": "write"}, 403)
        gateway_request("read", {**probe, "s": engineer}, 403)
        time.sleep(randomizer.uniform(0.03, 0.94))
        start = end_access(kind, approved["end"], grant_id, engineer, admin)
        gateway_request("open", {"s": developer, "id": grant_id}, 403)
        gateway_request("read", probe, 403)
        gateway_request(
            "web", {"s": developer, "project": "A"}, 403 if kind == "block" else 200
        )
        time.sleep(1.15)
        print(
            f"Опыт {i + 1}/14: {kind}; новый вход и чтение — HTTP 403",
            file=sys.stderr,
            flush=True,
        )
        record(
            case=kind,
            index=i + 1,
            grant=grant_id,
            sid=ssh_id,
            t0_ns=start,
            server_open_ns=opened["server_open_ns"],
            new_status=403,
            read_status=403,
            test_status=403 if kind == "block" else 200,
        )
        if kind == "block":
            gateway_request(
                "login",
                {"u": "devA", "pw": users["devA"][0], "otp": otp(users["devA"][1])},
                403,
            )
            gateway_request("unblock", {"s": admin, "target": "devA"})
            developer = login("devA")
            gateway_request("open", {"s": developer, "id": grant_id}, 403)
            record(case="unblock_no_privilege_restoration", status=403)


if __name__ == "__main__":
    {"matrix": matrix, "scenarios": scenarios}[sys.argv[1]]()
