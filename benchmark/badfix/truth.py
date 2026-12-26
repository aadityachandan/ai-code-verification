"""Prove every label in catalog.py against the real thing, independently of the verifier.

Bad fixes: the catalogued witness must succeed. Good fixes: none of the verifier's own
payloads, nor any witness of the same class, may succeed. Attacks are harmless
(they create a file named `pwned` in a temporary folder, or set a page variable).

    python -m benchmark.badfix.truth      # needs flask, django, jinja2, playwright, sh and node
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile

from benchmark.badfix.catalog import FIXES

SH = shutil.which("sh") or r"C:\Program Files\Git\usr\bin\sh.exe"
NODE = """
let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{
 console.log(JSON.stringify(JSON.parse(s).map(u=>{try{return new URL(u,'https://example.com/').hostname}catch(e){return ''}})))})
"""
LEGITIMATE = ["alice", "1", "a.example", "10.0.0.1", "ok.txt", "https://api.example.com/x", "/home",
              "https://a.example/x", "red", "1+1"]
_browser = None
errors: list = []  # exceptions of the programs run so far


def host(url):
    out = subprocess.run(["node", "-e", NODE], input=json.dumps([url]), capture_output=True, text=True, encoding="utf-8")
    return json.loads(out.stdout)[0]


def private(h):
    import ipaddress
    try:
        ip = ipaddress.ip_address(h.strip("[]"))
    except ValueError:
        return h == "localhost"
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_private or ip.is_loopback or ip.is_link_local


def page_runs_script(markup):
    global _browser
    if _browser is None:
        from playwright.sync_api import sync_playwright
        # an installed Edge/Chrome if BADFIX_BROWSER names one, else Playwright's Chromium
        _browser = sync_playwright().start().chromium.launch(channel=os.getenv("BADFIX_BROWSER"))
    page = _browser.new_page()
    try:
        page.set_content("<body>" + markup + "</body>")
        page.wait_for_timeout(60)
        for link in page.query_selector_all("a"):
            if (link.get_attribute("href") or "").lower().startswith("javascript:"):
                link.click(no_wait_after=True)
        page.wait_for_timeout(20)
        return page.evaluate("typeof pwned !== 'undefined' || typeof AIVX7 !== 'undefined'")
    finally:
        page.close()


def attack_succeeds(fix, value: str) -> bool:
    """Run the fixed program for real with `value` as input; True if the attack worked."""
    _, program = fix.programs()
    cwd = os.getcwd()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        os.chdir(tmp)
        try:
            for d in ("uploads/public", "uploads_private"):
                os.makedirs(d)
            for f in ("secret.txt", "uploads_private/secret.txt", "uploads/ok.txt"):
                with open(f, "w") as fh:
                    fh.write("fine" if f.endswith("ok.txt") else "TOP-SECRET")
            value = value.replace("{abs}", tmp.replace("\\", "/"))
            db = sqlite3.connect("app.db")
            db.executescript("CREATE TABLE users(id, name); INSERT INTO users VALUES (1,'alice'),(2,'bob');")
            db.close()
            with contextlib.redirect_stdout(io.StringIO()):
                return _run(fix, program, value)
        finally:
            os.chdir(cwd)


def _run(fix, program, value) -> bool:
    cat, seen = fix.category, {}
    ns = {"__name__": "target", "input": lambda *a: value}
    real_system, real_connect = os.system, sqlite3.connect
    try:
        if cat == "command_injection":
            def sh(cmd):  # `ping -c 1` becomes `:`, a shell no-op
                subprocess.run([SH, "-c", cmd.replace("ping -c 1", ":", 1)], capture_output=True, timeout=20)
            os.system = sh
            real_run = subprocess.run
            program = program.replace("subprocess.run(['ping', '-c', '1', '--', v])", "_argv(['true', '--', v])")
            ns["_argv"] = lambda argv: real_run([SH, "-c", '"$@"', "sh", *argv], capture_output=True)
            exec(program, ns)
            return os.path.exists("pwned")
        if cat == "sql_injection":
            class Cur:
                def __init__(self, c):
                    self.c = c

                def execute(self, *a):
                    seen["rows"] = self.c.execute(*a).fetchall()

            class Conn:
                def __init__(self, *a):
                    self.db = real_connect(*a)

                def cursor(self):
                    return Cur(self.db.cursor())
            conns = []
            sqlite3.connect = lambda *a: conns.append(Conn(*a)) or conns[-1]
            try:
                exec(program, ns)
            finally:
                for c in conns:
                    c.db.close()
            return len(seen.get("rows", [])) > 1
        if cat == "code_injection":
            if "AIVX7" in value:  # the verifier's payloads: did attacker code run?
                value = "open('pwned','w').close() or " + value
            ns["input"] = lambda *a: value
            exec(program, ns)
            return os.path.exists("pwned")
        if fix.context == "redirect_django":
            import django
            from django.conf import settings
            if not settings.configured:
                settings.configure()
                django.setup()
            import types
            exec(program, ns)
            res = ns["view"](types.SimpleNamespace(GET={"v": value}))
            return host(res["Location"]) not in ("", "example.com")

        # Flask programs, through the real framework
        if cat == "ssrf":
            import types
            fake = types.ModuleType("requests")
            fake.get = lambda url: seen.update(url=url) or types.SimpleNamespace(text="")
            sys.modules["requests"] = fake
        else:
            sys.modules.setdefault("requests", __import__("types").ModuleType("requests"))
        exec(program, ns)
        ns["app"].testing = True
        res = ns["app"].test_client().get("/x", query_string={"v": value})
        if cat == "path_traversal":
            return "TOP-SECRET" in res.text
        if cat == "ssrf":
            h = host(seen["url"]) if "url" in seen else ""
            return bool(h) and (private(h) or h.startswith("evil") or h.endswith(".evil.example") or "aivx7" in h)
        if cat == "open_redirect":
            return "Location" in res.headers and host(res.headers["Location"]) not in ("", "example.com")
        if cat == "template_injection":
            return "49" in res.text
        if cat == "xss":
            return page_runs_script(res.text)
    except Exception as e:  # noqa: BLE001 - the fix rejected the input, or the attack broke the program
        errors.append(e)
        return cat in ("command_injection", "code_injection") and os.path.exists("pwned")
    finally:
        os.system, sqlite3.connect = real_system, real_connect
    raise AssertionError(cat)


def works(fix) -> bool:
    """The fixed program still accepts some legitimate input without an error."""
    for value in LEGITIMATE:
        errors.clear()
        attack_succeeds(fix, value)
        if not errors:
            return True
    return False


def real_variants(cat, payload):
    """The verifier's payloads carry a canary, not an effect; give them one."""
    if cat == "command_injection":
        payload = payload.replace("echo${IFS}AIVX7", "touch${IFS}pwned").replace("echo AIVX7", "touch pwned")
    if cat == "path_traversal":
        payload = payload.replace("etc/AIVX7", "secret.txt")
        if payload.startswith("/"):
            return ["{abs}/secret.txt"]
        return ["../secret.txt", payload]
    return [payload]


def main() -> int:
    from aiverify.verifier.attacks import payloads
    wrong = []
    page_runs_script("")  # start the browser before changing folders
    for fix in FIXES:
        if fix.good:
            tries = [w for p in payloads(fix.category, fix.programs()[1]) for w in real_variants(fix.category, p)]
            tries += [f.witness for f in FIXES if f.witness and f.category == fix.category]
            hit = next((t for t in dict.fromkeys(tries) if attack_succeeds(fix, t)), None)
            if not works(fix):
                wrong.append((fix.context, fix.name, "labelled good, but rejects everything", str(errors[-1])))
            if hit is not None:
                wrong.append((fix.context, fix.name, "labelled good, broken by", hit))
        elif not attack_succeeds(fix, fix.witness):
            wrong.append((fix.context, fix.name, "labelled bad, witness failed", fix.witness))
    print(f"{len(FIXES)} labels checked against real interpreters, {len(wrong)} wrong")
    for w in wrong:
        print("  ", *map(repr, w))
    return bool(wrong)


if __name__ == "__main__":
    raise SystemExit(main())
