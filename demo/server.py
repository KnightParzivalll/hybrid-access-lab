import json
import subprocess
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = Path(__file__).resolve().parent
states = {"office": {}, "remote": {}}
address = "127.0.0.1:8765"


def compose(*args, source=None):
    return subprocess.run(["docker", "compose", *args], input=source, cwd=ROOT.parent,
                          text=True, capture_output=True, timeout=15, check=True).stdout


def execute(network, action, user="devA", duration=45):
    state = states[network]
    if action == "closed":
        logs = compose("logs", "--no-log-prefix", "--tail", "300", "gw")
        for line in reversed(logs.splitlines()):
            if line.startswith("{"):
                event = json.loads(line)
                if event.get("sid") == state.get("sid") and event.get("event") == "ssh_exit":
                    state["closed"] = True
                    break
        return {"state": public(state)}
    if action not in "A B matrix request approve reject revoke open read write".split():
        raise ValueError
    if user not in ("devA", "devB", "design", "admin", "engineer") or duration not in (10,30,45,60):
        raise ValueError
    if action == "request" and state.get("phase") in ("pending","active") and not state.get("closed"):
        raise ValueError
    if action == "open" and state.get("sid") and not state.get("closed"):
        raise ValueError
    args = json.dumps([action, user, state, duration])
    output = compose("exec", "-T", network, "python3", "-", args,
                     source=(ROOT / "action.py").read_text())
    code, result = json.loads(output)
    if code == 200:
        if action == "request":
            state.clear()
            state.update(id=result["id"], phase="pending")
        elif action == "approve":
            state.update(phase="active", end=result["end"])
        elif action in ("reject","revoke"):
            state["phase"] = action
        elif action == "open":
            state.update(sid=result["sid"], session=result["session"], closed=False)
    return {"code": code, "state": public(state),
            "detail": result.get("record") or result.get("error"), "rows": result.get("rows")}


def public(state):
    import time
    if state.get("phase") == "active" and time.time() >= state["end"]:
        state["phase"] = "expired"
    return {k:v for k,v in state.items() if k != "session"}


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def log_request(self, code="-", size="-"):
        if isinstance(code, int) and code >= 500:
            super().log_request(code, size)

    def reply(self, body, mime="application/json"):
        data = body if isinstance(body,bytes) else json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type",mime)
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length",str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.headers.get("Host") != address or self.path != "/":
            return self.send_error(404)
        self.reply((ROOT/"index.html").read_bytes(),"text/html; charset=utf-8")

    def do_POST(self):
        if (self.path != "/api" or self.headers.get("Host") != address
                or self.headers.get("Origin") != "http://" + address
                or self.headers.get("Content-Type") != "application/json"):
            return self.send_error(403)
        try:
            length = int(self.headers["Content-Length"])
            if not 0 < length < 1024:
                raise ValueError
            params = json.loads(self.rfile.read(length))
            public(states[params["network"]])
            self.reply(execute(**params))
        except (ValueError, KeyError, TypeError):
            self.reply({"error":"Проверьте состояние заявки и повторите действие"})
        except (OSError, subprocess.SubprocessError):
            self.reply({"error":"Проверьте контейнеры командой docker compose ps"})


if __name__ == "__main__":
    print("http://" + address, flush=True)
    HTTPServer(("127.0.0.1",8765),Handler).serve_forever()
