import socket
import sys

from client import gateway_request, login, record

client_name = sys.argv[1]
developer = login("devA")
engineer = login("engineer")
for peer in sys.argv[2:]:
    addr, port = peer.split(":")
    try:
        with socket.create_connection((addr, int(port)), 0.35):
            pass
    except OSError:
        record(
            case="direct_backend",
            client=client_name,
            addr=addr,
            port=port,
            result="unreachable",
        )
    else:
        raise AssertionError("unexpected direct connection")


def grant():
    grant_id = gateway_request(
        "request",
        {
            "s": developer,
            "reason": "simultaneous incident",
            "resource": "prodA",
            "action": "read",
            "duration": 45,
        },
    )["id"]
    gateway_request("approve", {"s": engineer, "id": grant_id})
    return grant_id


first_grant, second_grant = (grant(), grant())
for username in ("devB", "design", "engineer", "admin"):
    gateway_request("open", {"s": login(username), "id": first_grant}, 403)
    record(case="another_users_valid_grant", user=username, status=403)
sid1 = gateway_request("open", {"s": developer, "id": first_grant})["sid"]
sid2 = gateway_request("open", {"s": developer, "id": second_grant})["sid"]
gateway_request("revoke", {"s": engineer, "id": first_grant})
gateway_request("read", {"s": developer, "sid": sid1, "action": "read"}, 403)
assert gateway_request("read", {"s": developer, "sid": sid2, "action": "read"})[
    "record"
].startswith("DIAG")
gateway_request("revoke", {"s": engineer, "id": second_grant})
record(case="independent_grants", client=client_name, revoked=403, unaffected=200)
