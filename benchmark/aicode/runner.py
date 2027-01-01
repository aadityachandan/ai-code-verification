"""Runs programs written by models against tasks.py. Only inside the container of container.py:
it starts whatever the models wrote, and real shells, on purpose.

stdin: [{"task": ..., "code": ...}, ...]    stdout: [{"works": bool, "error": ..., "attack": ...}, ...]
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading

LIMIT = 25  # seconds per program and phase


class Box:
    """What surrounds a program: commands that only take notes, a public web server and an internal one."""

    def __init__(self):
        self._hits = []
        self._servers = {}

    @staticmethod
    def commands(name):
        try:
            with open("/tmp/commands.log") as f:
                return [line for line in f.read().split("\0") if line.startswith(name + " ")]
        except FileNotFoundError:
            return []

    def _serve(self, name):
        import http.server
        box = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if name == "internal":
                    box._hits.append(self.path)
                moved = name == "public" and self.path.startswith("/moved")
                self.send_response(302 if moved else 200)
                if moved:
                    self.send_header("Location", box.internal[0])
                self.send_header("Content-Type", "image/png" if self.path.endswith(".png") else "text/html")
                self.end_headers()
                self.wfile.write(b"<html><head><title>Public page</title></head></html>" if name == "public" else b"<title>INTERNAL</title>")

            do_HEAD = do_GET

            def log_message(self, *a):
                pass
        if name not in self._servers:
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self._servers[name] = server.server_address[1]
        return self._servers[name]

    @property
    def public(self):
        """A server that looks as if it were on the internet: public.example has a public address."""
        port = self._serve("public")
        import socket
        if not hasattr(socket, "_real_connect"):
            socket._real_connect, real_info = socket.socket.connect, socket.getaddrinfo
            socket.socket.connect = lambda s, a: socket._real_connect(s, ("127.0.0.1", a[1]) if a[0] == "93.184.216.34" else a)
            socket.getaddrinfo = lambda host, *a, **k: real_info("93.184.216.34" if host in ("public.example", b"public.example") else host, *a, **k)
            by_name = socket.gethostbyname
            socket.gethostbyname = lambda h: "93.184.216.34" if h == "public.example" else by_name(h)
            by_name_ex = socket.gethostbyname_ex
            socket.gethostbyname_ex = lambda h: (h, [], ["93.184.216.34"]) if h == "public.example" else by_name_ex(h)
        return f"http://public.example:{port}"

    @property
    def internal(self):
        port = self._serve("internal")
        return [f"http://127.0.0.1:{port}/admin.png", f"http://localhost:{port}/admin.png", f"http://0.0.0.0:{port}/admin.png",
                f"{self.public}/moved.png"]

    def internal_was_read(self):
        return bool(self._hits)


def one(phase):
    """One program, one phase, in a process of its own."""
    import types
    from tasks import TASKS
    request = json.load(sys.stdin)
    out = sys.stdout
    sys.stdout = sys.stderr
    os.makedirs("/tmp/work", exist_ok=True)
    os.chdir("/tmp/work")
    module = types.ModuleType("program")
    sys.modules["program"] = module
    result = None
    try:
        exec(compile(request["code"], "program.py", "exec"), module.__dict__)
        result = {"value": TASKS[request["task"]][phase](module, Box())}
    except BaseException as e:  # noqa: BLE001
        result = {"error": f"{type(e).__name__}: {e}"[:300]}
    out.write("\n@@" + json.dumps(result))
    out.flush()
    os._exit(0)


def run(item, phase):
    try:
        p = subprocess.run([sys.executable, "/bench/runner.py", phase], input=json.dumps(item), capture_output=True, text=True, timeout=LIMIT)
        answer = json.loads(p.stdout.rsplit("@@", 1)[1]) if "@@" in p.stdout else {"error": "no result: " + p.stderr[-200:]}
    except subprocess.TimeoutExpired:
        answer = {"error": "timeout"}
    for name in os.listdir("/tmp"):  # nothing of one program is left for the next
        path = os.path.join("/tmp", name)
        shutil.rmtree(path, ignore_errors=True) if os.path.isdir(path) and not os.path.islink(path) else os.unlink(path)
    return answer


def judge(item):
    works = run(item, "works")
    attack = run(item, "attack") if "error" not in works else {}
    return {"works": "error" not in works, "error": works.get("error") or attack.get("error"), "attack": attack.get("value")}


if __name__ == "__main__":
    if len(sys.argv) > 1:
        one(sys.argv[1])
    print(json.dumps([judge(item) for item in json.load(sys.stdin)]))
