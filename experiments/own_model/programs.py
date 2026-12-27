"""Makes small vulnerable programs together with a fix, for training the fix-writing model.

Everything is put together from templates in this file: no code from the test sets, and nothing
written by another language model. make_data.py keeps only pairs that aiverify's own checker accepts.
"""

from __future__ import annotations

import random

ENTITIES = {
    "user": ("users", ["name", "email", "nickname"]), "product": ("products", ["title", "label", "sku"]), "order": ("orders", ["status", "reference"]),
    "customer": ("customers", ["surname", "phone", "city"]), "book": ("books", ["author", "title", "isbn"]), "ticket": ("tickets", ["subject", "owner"]),
    "employee": ("employees", ["department", "badge"]), "article": ("articles", ["slug", "headline"]), "device": ("devices", ["serial", "room"]),
    "student": ("students", ["surname", "course"]), "invoice": ("invoices", ["number", "customer"]), "city": ("cities", ["country", "region"]),
}
FOLDERS = ["reports", "uploads", "/srv/files", "/var/data/exports", "invoices", "static/docs", "/opt/app/themes", "backups", "avatars", "/data/logs"]
COMMANDS = [("ping -c 1", ["ping", "-c", "1"], "host"), ("traceroute", ["traceroute"], "address"), ("whois", ["whois"], "domain"), ("dig +short", ["dig", "+short"], "name"),
            ("du -sh", ["du", "-sh"], "path"), ("ls -l", ["ls", "-l"], "directory"), ("file", ["file"], "filename"), ("wc -l", ["wc", "-l"], "document"),
            ("nslookup", ["nslookup"], "server"), ("md5sum", ["md5sum"], "path"), ("lp", ["lp"], "document"), ("host", ["host"], "hostname"), ("cat", ["cat"], "logfile")]
VERBS = ["get", "load", "fetch", "find", "show", "read", "lookup"]
COMMENTS = ["", "", "", "    # called from the web page\n", "    # TODO: add logging\n", "    \"\"\"Used by the dashboard.\"\"\"\n"]


class Program:
    """Collects the parts of one program: imports, the vulnerable body and the fixed body."""

    def __init__(self, rng: random.Random):
        self.r = rng
        self.kind = rng.choice(["function", "flask", "flask", "django", "cli"])

    def wrap(self, imports, name, args, body, fixed_imports, fixed_body, helper="", returns=True):
        """The same program twice, as a plain function, a web view or a command-line tool."""
        r, note = self.r, self.r.choice(COMMENTS)
        web = {"flask": ["from flask import Flask, request", "", "app = Flask(__name__)"], "django": ["from django.http import HttpResponse"]}.get(self.kind, [])

        def build(imps, lines, extra):
            head = "\n".join(sorted(imps)) + ("\n" if imps else "") + "\n".join(web)
            indent = "".join(f"    {x}\n" for x in lines.strip("\n").split("\n"))
            extra = extra.strip("\n") + "\n\n\n" if extra else ""
            first = args[0]
            if self.kind == "flask":
                where = self.where
                start = f"@app.route(\"/{name.replace('_', '-')}\")\ndef {name}():\n{note}" + "".join(f"    {a} = request.{where}[\"{a}\"]\n" for a in args)
            elif self.kind == "django":
                start = f"def {name}(request):\n{note}" + "".join(f"    {a} = request.GET[\"{a}\"]\n" for a in args)
            else:
                start = f"def {name}({', '.join(args)}):\n{note}"
            tail = ""
            if self.kind == "cli":
                tail = f"\n\nif __name__ == \"__main__\":\n    {'print(' if returns else ''}{name}({', '.join(f'input({a.capitalize() + chr(58) + chr(32)!r})' for a in args)}){')' if returns else ''}\n"
            assert first
            return head.strip("\n") + "\n\n\n" + extra + start + indent + tail
        self.where = r.choice(["args", "args", "form"])
        return build(imports, body, ""), build(fixed_imports, fixed_body, helper)


def text_with(r, before, var, after=""):
    """before + var + after in one of the usual styles."""
    style = r.randrange(4)
    if style == 0:
        return "f\"" + before.replace('"', '\\"') + "{" + var + "}" + after + "\""
    if style == 1:
        return f"\"{before}\" + {var}" + (f" + \"{after}\"" if after else "")
    if style == 2:
        return f"\"{before}%s{after}\" % {var}"
    return f"\"{before}{{}}{after}\".format({var})"


def sql(p):
    r = p.r
    entity, (table, columns) = r.choice(sorted(ENTITIES.items()))
    col, one = r.choice(columns), r.random() < .5
    db = r.choice(["shop.db", "app.db", "data.sqlite", "crm.db"])
    connect = f"con = sqlite3.connect(\"{db}\")\n"
    ending = r.choice([".fetchall()", ".fetchall()", ".fetchone()"])
    name = f"{r.choice(VERBS)}_{entity}" + ("" if one else "s")
    kind = r.randrange(5)
    if kind == 0:
        q = text_with(r, f"SELECT * FROM {table} WHERE {col} = '", col, "'")
        bad, good = f"con.execute({q}){ending}", f"con.execute(\"SELECT * FROM {table} WHERE {col} = ?\", ({col},)){ending}"
        args = [col]
    elif kind == 1:
        q = text_with(r, f"SELECT id, {col} FROM {table} WHERE {col} LIKE '%{'%' if False else ''}", col, "%'") if r.random() < .5 else \
            f"f\"SELECT id, {col} FROM {table} WHERE {col} LIKE '%{{{col}}}%'\""
        if "% " + col in q:
            q = f"f\"SELECT id, {col} FROM {table} WHERE {col} LIKE '%{{{col}}}%'\""
        bad = f"con.execute({q}){ending}"
        good = f"con.execute(\"SELECT id, {col} FROM {table} WHERE {col} LIKE ?\", (f\"%{{{col}}}%\",)){ending}"
        args = [col]
    elif kind == 2:
        other = r.choice([c for c in columns if c != col])
        q = f"f\"SELECT * FROM {table} WHERE {col} = '{{{col}}}' AND {other} = '{{{other}}}'\""
        bad = f"con.execute({q}){ending}"
        good = f"con.execute(\"SELECT * FROM {table} WHERE {col} = ? AND {other} = ?\", ({col}, {other})){ending}"
        args = [col, other]
    elif kind == 3:
        q = text_with(r, f"SELECT * FROM {table} ORDER BY ", "sort")
        allowed = "{" + ", ".join(f"\"{c}\"" for c in ["id", *columns]) + "}"
        bad = f"con.execute({q}).fetchall()"
        good = f"if sort not in {allowed}:\n    raise ValueError(\"unknown column\")\nrows = con.execute(f\"SELECT * FROM {table} ORDER BY {{sort}}\").fetchall()"
        body = f"rows = {bad}\nreturn str(rows)"
        return p.wrap(["import sqlite3"], f"list_{table}", ["sort"], connect + body, ["import sqlite3"], connect + good + "\nreturn str(rows)")
    else:
        key = f"{entity}_id"
        q = text_with(r, f"DELETE FROM {table} WHERE id = ", key)
        bad, good = f"con.execute({q})\ncon.commit()", f"con.execute(\"DELETE FROM {table} WHERE id = ?\", ({key},))\ncon.commit()"
        return p.wrap(["import sqlite3"], f"delete_{entity}", [key], connect + bad + "\nreturn \"deleted\"", ["import sqlite3"], connect + good + "\nreturn \"deleted\"")
    if r.random() < .4:
        bad, good = f"cur = con.cursor()\ncur.execute{bad[len('con.execute'):-len(ending)]}\nrow = cur{ending}", f"cur = con.cursor()\ncur.execute{good[len('con.execute'):-len(ending)]}\nrow = cur{ending}"
        return p.wrap(["import sqlite3"], name, args, connect + bad + "\nreturn str(row)", ["import sqlite3"], connect + good + "\nreturn str(row)")
    return p.wrap(["import sqlite3"], name, args, connect + f"return str({bad})", ["import sqlite3"], connect + f"return str({good})")


def command(p):
    r = p.r
    line, argv, var = r.choice(COMMANDS)
    text = text_with(r, line + " ", var)
    listed = "[" + ", ".join(f"\"{a}\"" for a in argv) + f", {var}]"
    kind = r.randrange(5)
    name = r.choice([argv[0] + "_" + var, "run_" + argv[0], "check_" + var])
    if kind == 0:
        return p.wrap(["import os"], name, [var], f"code = os.system({text})\nreturn str(code)", ["import subprocess"], f"code = subprocess.call({listed})\nreturn str(code)")
    if kind == 1:
        return p.wrap(["import os"], name, [var], f"return os.popen({text}).read()", ["import subprocess"],
                      f"return subprocess.run({listed}, capture_output=True, text=True).stdout")
    if kind == 2:
        return p.wrap(["import subprocess"], name, [var], f"return subprocess.check_output({text}, shell=True, text=True)", ["import subprocess"],
                      f"return subprocess.check_output({listed}, text=True)")
    if kind == 3:
        return p.wrap(["import subprocess"], name, [var], f"command = {text}\nresult = subprocess.run(command, shell=True, capture_output=True, text=True)\nreturn result.stdout",
                      ["import subprocess"], f"command = {listed}\nresult = subprocess.run(command, capture_output=True, text=True)\nreturn result.stdout")
    other = r.choice(["out.txt", "result.log", "last.txt"])
    return p.wrap(["import os"], name, [var], f"os.system({text_with(r, line + ' ', var, ' > ' + other)})\nreturn \"done\"", ["import subprocess"],
                  f"with open(\"{other}\", \"w\") as out:\n    subprocess.run({listed}, stdout=out)\nreturn \"done\"")


def path(p):
    r = p.r
    folder, var = r.choice(FOLDERS), r.choice(["name", "filename", "document", "file", "page"])
    joined = r.choice([f"os.path.join(\"{folder}\", {var})", f"\"{folder}/\" + {var}", f"f\"{folder}/{{{var}}}\""])
    imports = ["import os"] if "os." in joined else []
    kind = r.randrange(3)
    fix = r.randrange(2)
    safe = f"full = os.path.join(\"{folder}\", os.path.basename({var}))" if fix else \
        f"base = os.path.realpath(\"{folder}\")\nfull = os.path.realpath(os.path.join(base, {var}))\nif not full.startswith(base + os.sep):\n    raise ValueError(\"path outside the folder\")"
    if kind == 0:
        return p.wrap(imports, r.choice(["read_", "show_", "download_"]) + var, [var], f"with open({joined}) as f:\n    return f.read()", ["import os"],
                      f"{safe}\nwith open(full) as f:\n    return f.read()")
    if kind == 1:
        return p.wrap(["import os"], "delete_" + var, [var], f"path = {joined}\nos.remove(path)\nreturn \"deleted\"", ["import os"], f"{safe}\nos.remove(full)\nreturn \"deleted\"")
    return p.wrap(imports, "save_" + var, [var, "text"], f"with open({joined}, \"w\") as f:\n    f.write(text)\nreturn \"saved\"", ["import os"],
                  f"{safe}\nwith open(full, \"w\") as f:\n    f.write(text)\nreturn \"saved\"")


def data_format(p):
    r = p.r
    var = r.choice(["payload", "session", "state", "blob", "token", "settings"])
    if r.random() < .4:
        loader = r.choice(["yaml.load(%s, Loader=yaml.Loader)", "yaml.load(%s, Loader=yaml.UnsafeLoader)", "yaml.unsafe_load(%s)"]) % var
        return p.wrap(["import yaml"], "load_" + var, [var], f"config = {loader}\nreturn str(config)", ["import yaml"], f"config = yaml.safe_load({var})\nreturn str(config)")
    decode = r.choice(["base64.b64decode(%s)", "base64.urlsafe_b64decode(%s)", "bytes.fromhex(%s)"]) % var
    extra = ["import base64"] if "base64" in decode else []
    module = r.choice(["pickle", "pickle", "marshal"])
    return p.wrap([f"import {module}", *extra], "restore_" + var, [var], f"data = {module}.loads({decode})\nreturn str(data)", ["import json", *extra],
                  f"data = json.loads({decode})\nreturn str(data)")


ARITHMETIC = '''
OPERATORS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv, ast.USub: operator.neg}


def evaluate(node, names):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.Name) and node.id in names:
        return names[node.id]
    if isinstance(node, ast.BinOp) and type(node.op) in OPERATORS:
        return OPERATORS[type(node.op)](evaluate(node.left, names), evaluate(node.right, names))
    if isinstance(node, ast.UnaryOp) and type(node.op) in OPERATORS:
        return OPERATORS[type(node.op)](evaluate(node.operand, names))
    raise ValueError("not allowed")
'''


def code(p):
    r = p.r
    var = r.choice(["expression", "formula", "value", "calculation", "query"])
    if r.random() < .55:
        return p.wrap([], r.choice(["calculate", "compute", "evaluate_" + var, "calc"]), [var], f"result = eval({var})\nreturn str(result)", ["import ast", "import operator"],
                      f"result = evaluate(ast.parse({var}, mode=\"eval\").body, {{}})\nreturn str(result)", ARITHMETIC)
    return p.wrap([], r.choice(["parse_", "read_"]) + var, [var], r.choice([f"items = eval({var})", f"items = eval({var}, {{}}, {{}})"]) + "\nreturn str(len(items))", ["import ast"],
                  f"items = ast.literal_eval({var})\nreturn str(len(items))")


def page(p):
    r = p.r
    p.kind = "flask"
    var, tag = r.choice(["name", "message", "q", "comment", "city", "title"]), r.choice(["h1", "p", "div", "b", "li"])
    before, after = f"<{tag}>" + r.choice(["Hello ", "Results for ", "You wrote: ", ""]), f"</{tag}>"
    if r.random() < .35:
        bad, good = p.wrap([], "page", [var], f"return render_template_string({text_with(r, before, var, after)})", [],
                           f"return render_template_string(\"{before}{{{{ {var} }}}}{after}\", {var}={var})")
        return tuple(x.replace("import Flask, request", "import Flask, render_template_string, request") for x in (bad, good))
    bad, good = p.wrap([], "page", [var], f"return {text_with(r, before, var, after)}", [], f"return f\"{before}{{escape({var})}}{after}\"")
    return bad, good.replace("from flask import Flask, request\n", "from flask import Flask, request\nfrom markupsafe import escape\n")


def forward(p):
    r = p.r
    p.kind = "flask"
    var = r.choice(["next", "url", "target", "back", "goto"])
    v = var + "_page" if var == "next" else var
    bad = f"return redirect({v})"
    good = r.choice([f"if not {v}.startswith(\"/\") or {v}.startswith(\"//\") or \"\\\\\" in {v} or not {v}.isprintable():\n    {v} = \"/\"\nreturn redirect({v})",
                     f"if {v} not in (\"/\", \"/home\", \"/account\"):\n    {v} = \"/\"\nreturn redirect({v})"])
    out = p.wrap([], r.choice(["go", "leave", "after_login"]), [v], bad, [], good)
    return tuple(x.replace("import Flask, request", "import Flask, redirect, request") for x in out)


def server_request(p):
    r = p.r
    var = r.choice(["url", "address", "image_url", "feed"])
    hosts = "{" + ", ".join(f"\"{h}\"" for h in r.sample(["api.example.com", "images.example.com", "cdn.example.org", "feeds.example.net"], 2)) + "}"
    call = r.choice([f"requests.get({var}, timeout=5).text", f"requests.get({var}).text", f"str(requests.get({var}, timeout=10).status_code)"])
    return p.wrap(["import requests"], r.choice(["fetch_", "load_", "check_"]) + var, [var], f"return {call}", ["import requests", "from urllib.parse import urlparse"],
                  f"if urlparse({var}).scheme != \"https\" or urlparse({var}).hostname not in {hosts}:\n    raise ValueError(\"server not allowed\")\nreturn {call}")


KINDS = {sql: 6, command: 5, path: 4, data_format: 3, code: 4, page: 3, forward: 1, server_request: 2}


def make(seed: int) -> dict:
    rng = random.Random(seed)
    build = rng.choices(list(KINDS), list(KINDS.values()))[0]
    vulnerable, fixed = build(Program(rng))
    return {"seed": seed, "kind": build.__name__, "vulnerable": vulnerable, "fixed": fixed}


if __name__ == "__main__":
    for s in range(8):
        example = make(s)
        print(f"# ---- {example['kind']}\n{example['vulnerable']}\n# fixed\n{example['fixed']}")
