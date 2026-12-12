#!/usr/bin/python3
import os
import re
import sys
import time

session_id = sys.stdin.readline().strip()
if not re.fullmatch("[a-f0-9]{24}", session_id):
    sys.exit(1)


def emit(kind):
    print(kind, session_id, time.time_ns(), flush=True)


emit("OPEN")
for command in sys.stdin:
    if command.strip() == "read":
        emit("DIAG")
    else:
        emit("DENY")
with open("/tmp/ssh-close.log", "a") as log:
    print(
        session_id,
        time.time_ns(),
        os.environ["SSH_CONNECTION"].split()[1],
        file=log,
        flush=True,
    )
