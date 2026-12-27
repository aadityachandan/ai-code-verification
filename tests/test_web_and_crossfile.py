"""New vulnerability classes (Phase 6), framework models and cross-file taint."""

import pytest

from aiverify.analyzer.engine import detect_issues, detect_project, module_name


def types(code):
    return {i["type"] for i in detect_issues(code)["issues"]}


FLASK = 'from flask import Flask, request, redirect, render_template_string\napp = Flask(__name__)\n'


@pytest.mark.parametrize("code, expected", [
    (FLASK + 'import requests\n@app.route("/f")\ndef f():\n    return requests.get(request.args["u"]).text\n', "SSRF"),
    (FLASK + '@app.route("/h")\ndef h():\n    return render_template_string("Hi " + request.args["n"])\n', "TemplateInjection"),
    (FLASK + '@app.route("/s")\ndef s():\n    return f"<p>{request.args[\'q\']}</p>"\n', "XSS"),
    (FLASK + 'from markupsafe import Markup\ndef b():\n    return Markup(request.args["b"])\n', "XSS"),
    (FLASK + '@app.route("/l")\ndef l():\n    return redirect(request.args["next"])\n', "OpenRedirect"),
    (FLASK + 'from lxml import etree\n@app.post("/x")\ndef x():\n    return etree.fromstring(request.data)\n', "XXE"),
    ('import tarfile\nwith tarfile.open(p) as t:\n    t.extractall("out")\n', "TarSlip"),
    ('import jwt\njwt.decode(t, options={"verify_signature": False})\n', "JWTNoVerify"),
    ('import jwt\njwt.decode(t, key, algorithms=["none"])\n', "JWTNoVerify"),
    ('import requests\nrequests.get("https://x", verify=False)\n', "TLSVerifyDisabled"),
    ('import hashlib\nh = hashlib.md5(password.encode())\n', "WeakPasswordHash"),
    ('import random\nreset_token = str(random.getrandbits(64))\n', "InsecureRandom"),
    ('app.run(debug=True)\n', "DebugMode"),
])
def test_new_classes_detected(code, expected):
    assert expected in types(code)


@pytest.mark.parametrize("code", [
    'import requests\ndef fetch(base):\n    return requests.get(base + "/health", timeout=5)\n',
    FLASK + '@app.route("/h")\ndef h():\n    return render_template_string("Hi {{ n }}", n=request.args["n"])\n',
    FLASK + 'from markupsafe import escape\n@app.route("/s")\ndef s():\n    q = escape(request.args["q"])\n    return f"<p>{q}</p>"\n',
    'import tarfile\nwith tarfile.open(p) as t:\n    t.extractall("out", filter="data")\n',
    'import hashlib\nh = hashlib.md5(data).hexdigest()\n',
    'import random\nroll = random.randint(1, 6)\n',
    'import subprocess\nsubprocess.run(["make"], check=True)\n',
])
def test_safe_patterns_not_flagged(code):
    assert not types(code) - {"BroadException", "EmptyExcept"}


def test_route_parameters_are_attacker_controlled():
    code = 'import os\n@app.route("/p/<host>")\ndef p(host):\n    os.system("ping " + host)\n'
    issue = next(i for i in detect_issues(code)["issues"] if i["type"] == "CommandInjection")
    assert issue["sources"] == ["URL parameter 'host'"]


def test_django_class_based_and_aiohttp_views():
    cbv = 'import os\nclass V(View):\n    def get(self, request):\n        os.system(self.request.GET["c"])\n'
    aio = 'import os\nasync def h(request):\n    d = await request.post()\n    os.system(d["c"])\n'
    assert "CommandInjection" in types(cbv)
    assert "CommandInjection" in types(aio)


def _project(tmp_path):
    pkg = tmp_path / "shop"
    (pkg / "util").mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "util" / "__init__.py").write_text("")
    (pkg / "util" / "shell.py").write_text(
        'import os\n\ndef run(cmd):\n    return os.system("convert " + cmd)\n\n'
        'def lookup(conn, name):\n    return conn.execute("SELECT * FROM u WHERE n=\'" + name + "\'")\n')
    (pkg / "views.py").write_text(
        'from flask import request\nfrom .util.shell import run\nfrom shop.util import shell as sh\n\n'
        'def thumb():\n    run(request.args["file"])\n\n'
        'def user():\n    return sh.lookup(None, request.args["name"])\n')
    files = {str(p): p.read_text() for p in pkg.rglob("*.py")}
    return pkg, detect_project(files, str(pkg))


def test_cross_file_taint_reaches_sink_in_other_module(tmp_path):
    pkg, res = _project(tmp_path)
    shell = res[str(pkg / "util" / "shell.py")]["issues"]
    by_type = {i["type"]: i for i in shell}
    assert "CommandInjection" in by_type and "SQLInjection" in by_type
    assert by_type["CommandInjection"]["sources"][0].startswith("request.args [shop.views:")
    # Without the project, the same file only has unconfirmed risk findings
    alone = types((pkg / "util" / "shell.py").read_text())
    assert "CommandInjection" not in alone and "SQLInjection" not in alone


def test_module_names(tmp_path):
    (tmp_path / "pkg" / "a").mkdir(parents=True)
    (tmp_path / "pkg" / "__init__.py").write_text("")
    root = str(tmp_path / "pkg")
    assert module_name(str(tmp_path / "pkg" / "a" / "b.py"), root) == "pkg.a.b"
    assert module_name(str(tmp_path / "pkg" / "__init__.py"), root) == "pkg"
