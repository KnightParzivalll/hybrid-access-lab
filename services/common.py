import base64
import hmac
import json
import struct
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def otp(seed, offset=0):
    digest = hmac.digest(
        base64.b32decode(seed),
        struct.pack(">Q", int(time.time() // 30) + offset),
        "sha1",
    )
    offset_index = digest[-1] & 15
    return f"{(int.from_bytes(digest[offset_index : offset_index + 4], 'big') & 2147483647) % 1000000:06}"


def call(url, data, context=None, key=""):
    request = Request(
        url,
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "Authorization": key},
    )
    try:
        with urlopen(request, context=context, timeout=3) as response:
            return (response.status, json.load(response))
    except HTTPError as e:
        return (e.code, json.load(e))


def serve(port, handle_request, context=None):

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", 0))
                if not 0 < length < 32768:
                    raise ValueError("invalid content length")
                status, body = handle_request(
                    self, self.path, json.loads(self.rfile.read(length))
                )
            except PermissionError:
                status, body = (403, {"error": "refused"})
            except (KeyError, ValueError, TypeError, AssertionError):
                status, body = (400, {"error": "bad request"})
            except Exception as e:
                print(type(e).__name__, flush=True)
                status, body = (503, {"error": "unavailable"})
            payload = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("", port), Handler)
    if context:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
