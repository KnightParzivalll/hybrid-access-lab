import base64
import json
import os
import secrets
import subprocess
from pathlib import Path

os.umask(0o077)


def run(command):
    subprocess.run(command.split(), check=True, stdout=subprocess.DEVNULL)


def issue_certificate(name, folder, kind):
    run(
        f"openssl req -new -newkey rsa:2048 -nodes -subj /CN={name} -keyout {folder}/key -out /tmp/req"
    )
    Path("/tmp/ext").write_text(f"extendedKeyUsage={kind}\nsubjectAltName=DNS:{name}\n")
    run(
        f"openssl x509 -req -in /tmp/req -CA /init/ca -CAkey /init/key -set_serial {secrets.randbits(120)} -days 365 -extfile /tmp/ext -out {folder}/cert"
    )


if not Path("/init/done").exists():
    run(
        "openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=LabCA -keyout /init/key -out /init/ca -days 3650"
    )
    for name in ("gw", "office", "remote", "unknown"):
        issue_certificate(
            name, "/" + name, "serverAuth" if name == "gw" else "clientAuth"
        )
        Path("/" + name + "/ca").write_bytes(Path("/init/ca").read_bytes())
    for file in ("/gw/id", "/prod/host"):
        Path(file).unlink(missing_ok=True)
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", file], check=True
        )
    Path("/gw/hosts").write_text("prod " + Path("/prod/host.pub").read_text())
    Path("/prod/authorized").write_text(
        'restrict,command="/app/diagnostic.py" ' + Path("/gw/id.pub").read_text()
    )
    os.chmod("/prod/authorized", 0o644)
    os.chmod("/prod", 0o755)
    token = secrets.token_urlsafe(32)
    for service in ("gw", "control"):
        Path("/" + service + "/token").write_text(token)
    users = {
        name: [
            secrets.token_urlsafe(20),
            base64.b32encode(secrets.token_bytes(20)).decode(),
        ]
        for name in ["devA", "devB", "design", "engineer", "admin"]
    }
    for service in ("control", "office", "remote"):
        Path("/" + service + "/users").write_text(json.dumps(users))
    Path("/init/done").touch()
