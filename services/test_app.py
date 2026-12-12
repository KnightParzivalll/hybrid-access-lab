import os

from common import serve

PROJECT = os.environ["PROJECT"]


def page(handler, path, payload):
    if path != "/page":
        return 404, {}
    return 200, {"project": PROJECT, "content": f"test build {PROJECT}"}


serve(8000, page)
