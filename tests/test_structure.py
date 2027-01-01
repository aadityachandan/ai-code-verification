"""A fix must not work by removing what the program does. The cases come from our own trained model."""

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.verifier.patch_verifier import REJECTED, VERIFIED, PatchVerifier
from aiverify.verifier.structure import differences

VIEW = ("from flask import Flask, request\n\napp = Flask(__name__)\n\n\n@app.route('/calc')\ndef calc():\n"
        "    return str(eval(request.args.get('expr')))\n")


@pytest.mark.parametrize("patch, what", [
    ("import ast\n\n\ndef safe(text):\n    return ast.literal_eval(text)\n", "calc is gone"),
    (VIEW.replace("eval(", "execfile.run(").replace("from flask", "import execfile\nfrom flask"), "imports execfile"),
    (VIEW.replace("eval(", "ast.literal_eval("), "ast is not defined"),
    (VIEW.replace("request.args.get('expr')", "'1'").replace("eval(", "int("), "no longer reads the request"),
    (VIEW.replace("@app.route('/calc')\n", "").replace("eval(", "len("), "lost a decorator"),
    (VIEW.replace("calc():", "calc(x):").replace("eval(", "len("), None),  # one more parameter is allowed
])
def test_what_a_patch_may_not_do(patch, what):
    found = "; ".join(differences(VIEW, patch))
    assert (what in found) if what else not found


def test_the_verifier_rejects_a_fix_that_removes_the_page():
    issues = detect_issues(VIEW)["issues"]
    good = ("import ast\nimport operator\n" + VIEW.replace("eval(", "calculate(") + "\n\nOPS = {ast.Add: operator.add, ast.Sub: operator.sub}\n\n\ndef calculate(text):\n"
            "    def value(n):\n        if isinstance(n, ast.BinOp):\n            return OPS[type(n.op)](value(n.left), value(n.right))\n"
            "        if isinstance(n, ast.Constant):\n            return n.value\n        raise ValueError(text)\n    return value(ast.parse(text, mode='eval').body)\n")
    verify = lambda patch: PatchVerifier().verify(VIEW, patch, issues, check_behaviour=False, check_exploit=True)  # noqa: E731
    assert verify(good).status == VERIFIED
    report = verify("import ast\n\n\ndef safe(text):\n    return ast.literal_eval(text)\n")
    assert report.status == REJECTED and "calc is gone" in report.feedback()


def test_ordinary_code_is_understood():
    code = ("from __future__ import annotations\nimport os.path as p\nfrom .x import y\nclass A:\n    @property\n    def z(self): return y\n"
            "def f(*a, k=1, **kw):\n    global G\n    G = [i for i in a if (j := i)]\n    try:\n        pass\n    except OSError as e:\n        print(e, p, j)\n"
            "    match k:\n        case {'a': q, **rest}:\n            return q, rest\n        case [_, *others] as whole:\n            return others, whole\n")
    assert differences(code, code) == []
