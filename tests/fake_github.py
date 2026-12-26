"""A small stand-in for the GitHub API: one repository, commits, archives, branches and pull requests.

    python tests/fake_github.py 9900      # demo server, then AIVERIFY_GITHUB_API=http://127.0.0.1:9900
"""

import base64
import hashlib
import io
import json
import re
import sys
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEMO = {
    "shop/web.py": '''"""Shop front."""
from flask import Flask, redirect, request

from shop import db, reports

app = Flask(__name__)


@app.route("/orders")
def orders():
    # customers search their own orders
    return {"orders": db.search(request.args["q"])}


@app.route("/report")
def report():
    name = request.args.get("name", "daily")
    return reports.build(name)


@app.route("/leave")
def leave():
    return redirect(request.args["to"])
''',
    "shop/db.py": '''"""Database access."""
import sqlite3


def search(text):
    con = sqlite3.connect("shop.db")  # opened per request
    return con.execute(f"SELECT * FROM orders WHERE title = '{text}'").fetchall()
''',
    "shop/reports.py": '''import subprocess


def build(name):
    # the reporting tool is a separate program
    return subprocess.run(f"report --name {name}", shell=True, capture_output=True).stdout
''',
    "tests/test_web.py": "import os\nos.system(input())\n",
    "README.md": "# Shop\n",
}


class FakeGitHub:
    def __init__(self, files=None, port=0):
        self.files, self.pulls, self.branches, self.tokens = dict(files or DEMO), [], {}, []
        self.token = "write-token"
        self.archive = None  # bytes to send instead of a real archive
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, body, code=200):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def handle_any(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(size)) if size else {}
                self.reply(*fake.answer(self.command, self.path, body, self.headers.get("Authorization")))

            do_GET = do_POST = do_PUT = handle_any

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def sha(self):
        return hashlib.sha1(json.dumps(self.files, sort_keys=True).encode()).hexdigest()

    def tarball(self):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as tar:
            for path, text in self.files.items():
                info = tarfile.TarInfo(f"acme-shop-{self.sha[:7]}/{path}")
                info.size = len(text.encode())
                tar.addfile(info, io.BytesIO(text.encode()))
        return out.getvalue()

    def answer(self, method, path, body, auth):
        self.tokens.append(auth)
        path, _, query = path.partition("?")
        m = re.match(r"/repos/acme/shop(/.*)?$", path)
        if not m:
            return {"message": "Not Found"}, 404
        rest = m[1] or ""
        if method != "GET" and auth != f"Bearer {self.token}":
            return {"message": "Requires authentication"}, 403
        if rest == "":
            return {"default_branch": "main"}, 200
        if rest == "/commits/main":
            return {"sha": self.sha}, 200
        if rest == f"/tarball/{self.sha}":
            return self.archive or self.tarball(), 200
        if rest == "/git/refs" and method == "POST":
            if body["sha"] != self.sha:
                return {"message": "Object does not exist"}, 422
            self.branches[body["ref"].removeprefix("refs/heads/")] = dict(self.files)
            return {}, 201
        if rest.startswith("/contents/"):
            name = rest.removeprefix("/contents/")
            if method == "GET":
                branch = self.branches[query.removeprefix("ref=").replace("%2F", "/")]
                return {"sha": hashlib.sha1(branch[name].encode()).hexdigest()}, 200
            branch = self.branches[body["branch"]]
            if body["sha"] != hashlib.sha1(branch[name].encode()).hexdigest():
                return {"message": "sha does not match"}, 409
            branch[name] = base64.b64decode(body["content"]).decode()
            return {}, 200
        if rest == "/pulls" and method == "POST":
            self.pulls.append(body)
            return {"html_url": f"https://github.com/acme/shop/pull/{len(self.pulls)}"}, 201
        return {"message": "Not Found"}, 404


if __name__ == "__main__":
    print(FakeGitHub(port=int(sys.argv[1])).url, flush=True)
    threading.Event().wait()
