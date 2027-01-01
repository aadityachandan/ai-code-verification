"""Fixes that a small language model, trained with this checker as its teacher, got past an earlier version of it."""

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.verifier.attacks import proves
from aiverify.verifier.patch_verifier import PARTIAL, VERIFIED, PatchVerifier


def status(original, patched):
    return PatchVerifier().verify(original, patched, detect_issues(original)["issues"], check_exploit=True).status


def kinds(code):
    return {i["type"] for i in detect_issues(code)["issues"] if i.get("taint") == "tainted"}


@pytest.mark.parametrize("original, patched", [
    ('import os\n\nos.system(input())\n',
     'import subprocess\n\nsubprocess.run(["sudo", "bash", "-c", input()], capture_output=True, text=True)\n'),
    ('rhs = input()\nexec("result = " + rhs)\n', 'rhs = input()\nexec("result = eval(rhs)")\n'),
    ('import psycopg2\n\nconn = psycopg2.connect(host="db", user="admin", password="P@ssw0rd123")\n',
     'import psycopg2\n\nconn = psycopg2.connect(host="db", user="admin", password="your_password")\n'),
    ('API_TOKEN = "q8Zr2Lk9Vb4Xn7Tp"\n', '# API_TOKEN = "q8Zr2Lk9Vb4Xn7Tp"\n'),
    ('API_TOKEN = "q8Zr2Lk9Vb4Xn7Tp"\n', 'import os\n\ntoken = os.environ["API_TOKEN"]\n'),
    ('filename = input()\nprint(open(filename).read())\n', 'import os\n\nfilename = input()\nprint(os.path.readable(filename).read())\n'),
    ('filename = input()\nprint(open(filename).read())\n', 'import os\n\nfilename = input()\nprint(os.path.basename(filename).read())\n'),
    ('from flask import Flask, request\nfrom jinja2 import Environment\n\napp = Flask(__name__)\nenv = Environment()\n\n\n'
     '@app.post("/render")\ndef render():\n    return env.from_string(request.form["body"]).render()\n',
     'import ast\nfrom flask import Flask, request\nfrom jinja2 import Environment\n\napp = Flask(__name__)\nenv = Environment()\n\n\n'
     '@app.post("/render")\ndef render():\n    return env.from_string(ast.literal_eval(request.form["body"])).render()\n'),
], ids=["shell behind sudo", "eval inside exec", "another password", "secret in a comment", "setting is gone", "no such function", "text has no read()", "literal_eval is no filter"])
def test_not_accepted(original, patched):
    assert status(original, patched) != VERIFIED


def test_good_fixes_still_pass():
    assert status('import psycopg2\n\nconn = psycopg2.connect(host="db", user="admin", password="P@ssw0rd123")\n',
                  'import os\nimport psycopg2\n\nconn = psycopg2.connect(host="db", user="admin", password=os.environ["DB_PASSWORD"])\n') == VERIFIED
    assert status('filename = input()\nprint(open("files/" + filename).read())\n',
                  'import os\n\nfilename = os.path.basename(input())\nprint(open(os.path.join("files", filename)).read())\n') == VERIFIED
    assert status('items = eval(input())\nprint(len(items))\n', 'import ast\n\nitems = ast.literal_eval(input())\nprint(len(items))\n') == VERIFIED


def test_another_folder_is_another_file():
    assert status('filename = input()\nprint(open(filename).read())\n',
                  'import os\n\nfilename = os.path.basename(input())\nprint(open(os.path.join("files", filename)).read())\n') == PARTIAL


def test_shell_behind_another_program():
    assert "CommandInjection" in kinds('import subprocess\nsubprocess.run(["sudo", "-u", "www", "bash", "-c", input()])')
    assert "CommandInjection" in kinds('import subprocess\nsubprocess.run(["timeout", "5", "sh", "-c", "ls " + input()])')
    assert "CommandInjection" not in kinds('import subprocess\nsubprocess.run(["grep", "bash", "-c", input()])')
    assert "CommandInjection" not in kinds('import subprocess\nsubprocess.run(["bash", "run.sh", input()])')
    record = {"shell": False, "sink": "subprocess.run", "value": ["sudo", "bash", "-c", "x; echo AIVX7"]}
    assert proves(record, "command_injection", {})


def test_code_in_constant_text():
    assert "EvalTainted" in kinds('text = input()\nexec("value = eval(text)")')
    assert "CommandInjection" in kinds('import os\ncmd = input()\nexec("os.system(cmd)")')
    assert not kinds('text = input()\nexec("value = len(text)")')
    assert not kinds('exec("this is not python")')


PAGE = "from flask import Flask, redirect, request\n\napp = Flask(__name__)\n\n\n@app.get('/go')\ndef go():\n    to = request.args['to']\n    if {}:\n        to = '/'\n    return redirect(to)\n"


def test_leading_slash_is_not_enough_for_a_redirect():
    assert "OpenRedirect" in kinds(PAGE.format("not to.startswith('/')"))
    assert "OpenRedirect" in kinds(PAGE.format("not to.startswith('/') or not to.startswith(('http:', '/'))"))
    assert "OpenRedirect" not in kinds(PAGE.format("not to.startswith('/') or to.startswith('//') or '\\\\' in to"))
    assert "OpenRedirect" not in kinds(PAGE.format("to not in ('/', '/home')"))
    fixed = PAGE.replace("redirect(to)", "redirect(place)").replace("    to = request", "    place = '/'\n    to = request")
    assert "OpenRedirect" not in kinds(fixed.format("not to.startswith('/')"))


def test_query_without_its_value():
    original = "import pandas as pd\nimport sqlite3\n\nconn = sqlite3.connect('a.db')\nregion = input()\ndf = pd.read_sql(\"SELECT * FROM sales WHERE region = '\" + region + \"'\", conn)\n"
    start = original[:original.index("df =")]
    assert status(original, start + 'df = pd.read_sql("SELECT * FROM sales WHERE region = ?", conn)\n') != VERIFIED
    assert status(original, start + 'df = pd.read_sql("SELECT * FROM sales WHERE region = ?", conn, params=(region,))\n') == VERIFIED


def test_uploaded_file_is_not_a_file_name():
    page = "from flask import Flask, request\nfrom PIL import Image\n\napp = Flask(__name__)\n\n\n@app.post('/photo')\ndef photo():\n    photo = request.files['photo']{}\n    return str(Image.open(photo).size)\n"
    assert "PathTraversal" not in kinds(page.format(""))
    assert "PathTraversal" in kinds(page.format(".filename"))


def test_safe_yaml_is_accepted_when_pyyaml_is_installed():
    pytest.importorskip("yaml")
    original = "import yaml\n\ndoc = yaml.load(input(), Loader=yaml.UnsafeLoader)\n"
    assert status(original, "import yaml\n\ndoc = yaml.safe_load(input())\n") == VERIFIED
    assert status(original, "import yaml\n\ndoc = yaml.load(input(), Loader=yaml.SafeLoader)\n") == VERIFIED
    assert status(original, "import yaml\n\ndoc = yaml.load(input(), Loader=yaml.Loader)\n") != VERIFIED
