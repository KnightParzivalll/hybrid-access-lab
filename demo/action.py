import json
import sys
from client import call, ctx, users, otp


def send(path, **data):
    return call("https://gw:8443/" + path, data, ctx)


def login(user):
    password, seed = users[user]
    return send("login", u=user, pw=password, otp=otp(seed))


def run(action, user, state, duration):
    if action == "matrix":
        rows = []
        for name in users:
            code, auth = login(name)
            if code != 200:
                return code, {"error": name + " · вход отклонён"}
            for project in "AB":
                code, result = send("web", s=auth["s"], project=project)
                rows.append([name, project, code])
        return 200, {"rows": rows}

    if action in ("read", "write"):
        return send("read", s=state["session"], sid=state["sid"], action=action)
    if action in ("approve", "reject", "revoke"):
        user = "engineer"
    elif action in ("request", "open"):
        user = "devA"
    code, auth = login(user)
    if code != 200:
        return code, {"error": "Вход отклонён"}
    session = auth["s"]
    if action in ("A", "B"):
        return send("web", s=session, project=action)
    if action == "request":
        return send("request", s=session, resource="prodA", action="read",
                    duration=duration, reason="Диагностика ошибок проекта А")
    code, result = send(action, s=session, id=state["id"])
    if action == "open" and code == 200:
        result["session"] = session
    return code, result


print(json.dumps(run(*json.loads(sys.argv[1]))))
