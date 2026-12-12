import json
import secrets
import select
import ssl
import subprocess
import threading
import time
from pathlib import Path

from common import call, serve

sessions = {}
session_lock = threading.RLock()


def request_control(path, payload):
    return call(
        "http://control:8000" + path, payload, key=Path("/gw/token").read_text()
    )


def read_reply(process):
    if not select.select([process.stdout], [], [], 2)[0]:
        raise TimeoutError()
    return process.stdout.readline().strip()


def close_session(session_id):
    item = sessions.pop(session_id, None)
    if not item:
        return
    process, _ = item
    try:
        process.stdin.close()
        process.wait(timeout=2)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    print(
        json.dumps(
            {
                "event": "ssh_exit",
                "sid": session_id,
                "rc": process.returncode,
                "t_ns": time.time_ns(),
            }
        )
    )


def watch_session(session_id, end):
    while True:
        time.sleep(max(0, min(1, end - time.time())))
        with session_lock:
            if session_id not in sessions:
                return
            _process, grant_request = sessions[session_id]
            try:
                valid = (
                    time.time() < end
                    and request_control("/check", grant_request)[0] == 200
                )
            except Exception:
                valid = False
            if not valid:
                close_session(session_id)
                return


def api(handler, path, payload):
    device = dict(
        attribute
        for group in handler.connection.getpeercert()["subject"]
        for attribute in group
    )["commonName"]
    payload["device"] = device
    if path in (
        "/login",
        "/request",
        "/approve",
        "/reject",
        "/revoke",
        "/block",
        "/unblock",
    ):
        return request_control(path, payload)
    if path == "/web":
        status, result = request_control(path, payload)
        if status != 200:
            return (status, result)
        return call("http://test" + payload["project"].lower() + ":8000/page", {})
    if path == "/open":
        return open_session(payload, device)
    if path == "/read":
        return read_session(payload, device)
    return (403, {})


def start_ssh():
    return subprocess.Popen(
        [
            "ssh",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=2",
            "-o",
            "UserKnownHostsFile=/gw/hosts",
            "-o",
            "StrictHostKeyChecking=yes",
            "-i",
            "/gw/id",
            "diag@prod",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    )


def open_session(payload, device):
    payload["action"] = "read"
    status, result = request_control("/check", payload)
    if status != 200:
        return (status, result)
    session_id = secrets.token_hex(12)
    process = start_ssh()
    with session_lock:
        sessions[session_id] = (process, payload)
        try:
            process.stdin.write(session_id + "\n")
            process.stdin.flush()
            line = read_reply(process)
            if not line.startswith("OPEN " + session_id + " "):
                raise RuntimeError("SSH handshake")
            status, result = request_control("/check", payload)
            if status != 200:
                close_session(session_id)
                return (status, result)
            print(
                json.dumps(
                    {
                        "event": "ssh_open",
                        "sid": session_id,
                        "grant": payload["id"],
                        "device": device,
                        "t_ns": int(line.split()[2]),
                    }
                )
            )
            threading.Thread(
                target=watch_session, args=(session_id, result["end"]), daemon=True
            ).start()
            return (200, {"sid": session_id, "server_open_ns": int(line.split()[2])})
        except Exception:
            close_session(session_id)
            raise


def read_session(payload, device):
    with session_lock:
        item = sessions.get(payload["sid"])
        if not item:
            return (403, {})
        process, grant_request = item
        if (payload["s"], device, payload["action"]) != (
            grant_request["s"],
            grant_request["device"],
            "read",
        ):
            return (403, {})
        status, result = request_control("/check", grant_request)
        if status != 200:
            return (status, result)
        process.stdin.write("read\n")
        process.stdin.flush()
        return (200, {"record": read_reply(process)})


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/gw/cert", "/gw/key")
context.load_verify_locations("/gw/ca")
context.verify_mode = ssl.CERT_REQUIRED
serve(8443, api, context)
