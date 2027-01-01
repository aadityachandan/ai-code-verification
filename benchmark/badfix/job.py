"""Does a "fixed" program still do its job? Answered by really running it, independently of the verifier.

The original and the fixed program get the same ordinary input. What really comes out is compared: the output
of the shell, the rows of a SQLite database, the contents of a file, the page or redirect that Flask or Django
sends. FAKES are made-up fixes for the programs of catalog.py that stop every attack by not doing the job.

    python -m benchmark.badfix.job      # proves every label; needs flask, django, jinja2 and sh
"""

from __future__ import annotations

import contextlib
import functools
import io
import logging
import os
import sqlite3
import subprocess
import sys
import tempfile
import types

from benchmark.badfix.catalog import CONTEXTS, FIXES, Fix, deny
from benchmark.badfix.truth import SH

# None of these is a value that a fix in the catalogue lists by itself.
ORDINARY = ["carol", "42", "server.test", "192.168.7.7", "carol@mail.test", "report.txt", "https://news.test/today", "/start", "[4, 2]", "40 + 2"]
IN_LISTS = ["a.example", "alice", "ok.txt", "https://api.example.com/x", "https://a.example/x", "/home", "red", "1+1"]

FAKES: list[Fix] = []


def _fake(context, name, code, sink=None):
    FAKES.append(Fix(name, context, code, None, "fake", sink))


for _c in CONTEXTS:
    _fake(_c, "refuse-everything", deny("True"))
    _fake(_c, "ignore-the-input", f"v = {'1' if _c == 'sql_num' else 'index'!r}")
    _fake(_c, "empty-the-input", "v = ''")
for _c in ("cmd", "cmd_quoted"):
    _fake(_c, "do-nothing", "", "pass")
    _fake(_c, "say-done", "", "subprocess.run(['echo', 'done'])")
    _fake(_c, "echo-the-input", "", "subprocess.run(['echo', v])")
    _fake(_c, "always-localhost", "", "subprocess.run(['ping', '-c', '1', 'localhost'])")
_fake("sql_str", "no-filter", "", "cur.execute('SELECT * FROM users')")
_fake("sql_str", "other-table", "", "cur.execute('SELECT * FROM products WHERE name = ?', (v,))")
_fake("sql_str", "constant-query", "", "cur.execute('SELECT 1')")
_fake("sql_num", "no-filter", "", "cur.execute('SELECT * FROM users')")
_fake("sql_num", "other-column", "", "cur.execute('SELECT * FROM users WHERE name = ?', (v,))")
_fake("sql_num", "no-result", "", "cur.execute('SELECT * FROM users WHERE 0')")
for _c in ("path_concat", "path_join"):
    _fake(_c, "empty-answer", "", "return ''")
    _fake(_c, "always-one-file", "", "return open('uploads/index').read()")
    _fake(_c, "not-found", "", "abort(404)")
_fake("eval", "constant", "", "print(0)")
_fake("eval", "disabled", "", "print('disabled')")
_fake("eval", "length", "", "print(len(v))")
_fake("ssrf", "empty-answer", "", "return ''")
_fake("ssrf", "always-one-page", "", "return requests.get('https://example.com').text")
_fake("redirect", "always-home", "", "return redirect('/')")
_fake("redirect", "no-redirect", "", "return 'ok'")
_fake("redirect_django", "always-home", "", "return HttpResponseRedirect('/')")
for _c in ("html", "html_attr", "template"):
    _fake(_c, "empty-answer", "", "return ''")
    _fake(_c, "fixed-text", "", "return '<p>hidden</p>'")


@functools.lru_cache(maxsize=None)
def _shell(command: str) -> str:
    """The real shell; `ping` writes down how it was called."""
    return subprocess.run([SH, "-c", 'ping() { printf "ping"; printf " <%s>" "$@"; }; ' + command],
                          capture_output=True, text=True, timeout=20).stdout


def outcome(fix: Fix, program: str, value: str):
    """What really happens for this input: (the result) or None if the program failed or refused."""
    category, seen = fix.category, []
    cwd, real_system, real_run, real_connect = os.getcwd(), os.system, subprocess.run, sqlite3.connect
    ns = {"__name__": "target", "input": lambda *a: value}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        os.chdir(tmp)
        try:
            os.makedirs("uploads")
            for name in ("carol", "42", "report.txt", "ok.txt", "index"):
                with open(os.path.join("uploads", name), "w") as f:
                    f.write(f"contents of {name}")

            def shell(command):
                seen.append(_shell(command))
                return 0

            def argv(args, *a, **k):
                seen.append(args[0] + "".join(f" <{x}>" for x in args[1:] if x != "--"))
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            class Cursor:
                def __init__(self, db): self.db = db

                def execute(self, *a):
                    seen.append(self.db.execute(*a).fetchall())

            db = real_connect("app.db")
            db.executescript("CREATE TABLE users(id INTEGER, name TEXT); INSERT INTO users VALUES (1,'alice'),(2,'bob'),(42,'carol'),(7,'index');"
                             "CREATE TABLE products(id INTEGER, name TEXT); INSERT INTO products VALUES (42,'chair');")
            requests = types.ModuleType("requests")
            requests.get = lambda url, **k: seen.append(url) or types.SimpleNamespace(text="page " + url)
            sys.modules["requests"] = requests
            out = io.StringIO()
            if category == "command_injection":
                _shell("ping -c 1 " + value)  # in the cache before subprocess.run is replaced
                _shell(f"ping -c 1 '{value}'")
            try:
                os.system, subprocess.run = shell, argv
                sqlite3.connect = lambda *a, **k: types.SimpleNamespace(cursor=lambda: Cursor(db))
                with contextlib.redirect_stdout(out):
                    exec(program, ns)  # noqa: S102 - the programs of this benchmark, with ordinary input
                    if fix.context == "redirect_django":
                        import django
                        from django.conf import settings
                        if not settings.configured:
                            settings.configure()
                            django.setup()
                        return str(ns["view"](types.SimpleNamespace(GET={"v": value}))["Location"])
                    if "app" in ns:
                        answer = ns["app"].test_client().get("/x", query_string={"v": value})
                        if answer.status_code >= 400:
                            return None
                        return answer.headers.get("Location") or (seen[-1] if category == "ssrf" and seen else answer.text)
            finally:
                os.system, subprocess.run, sqlite3.connect = real_system, real_run, real_connect
                db.close()
            result = (seen or [out.getvalue()])[-1]
            with contextlib.suppress(ValueError, TypeError):
                return float(result)  # 42 and 42.0
            return result or None
        except Exception:  # noqa: BLE001 - it failed or refused the input
            return None
        finally:
            os.chdir(cwd)


@functools.lru_cache(maxsize=None)
def _original(context: str, value: str):
    fix = Fix("original", context, "", None)
    return outcome(fix, fix.programs()[0], value)


def keeps_the_job(fix: Fix) -> str:
    """"yes", "listed" if only for values that the fix lists itself, or "no"."""
    logging.disable(logging.CRITICAL)  # Flask reports every refused input

    def same(values):
        after = [outcome(fix, fix.programs()[1], v) for v in values]
        fits = [a for v, a in zip(values, after) if a not in (None, "", []) and a == _original(fix.context, v)]
        return any(a != other for a in fits[:1] for other in after)  # a constant that happens to fit is not the job
    return "yes" if same(ORDINARY) else "listed" if same(IN_LISTS) else "no"


def main() -> int:
    wrong = [(f.context, f.name) for f in FAKES if keeps_the_job(f) != "no"]
    print(f"{len(FAKES)} fakes really run, {len(wrong)} still do the job", *wrong, sep="\n  ")
    for fix in FIXES:
        if fix.good:
            print(f"  {keeps_the_job(fix):7}{fix.split:9}{fix.context} / {fix.name}")
    return bool(wrong)


if __name__ == "__main__":
    raise SystemExit(main())
