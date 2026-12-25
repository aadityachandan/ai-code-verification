"""AI agent code: model replies and tool arguments are attacker-controlled, and findings are
proven by replaying a model hijacked by a prompt injection."""

import os

import pytest

from aiverify.analyzer.engine import detect_issues, detect_project
from aiverify.verifier.exploit import CONFIRMED, NOT_REPRODUCED, confirm

CASES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "benchmark", "agent_cases")


def issues(code):
    return detect_issues(code)["issues"]


def kinds(code):
    return [i["type"] for i in issues(code)]


REPLY = ("import os\nfrom openai import OpenAI\nclient = OpenAI()\n"
         "text = client.chat.completions.create(model='m', messages=[]).choices[0].message.content\n")


def test_model_reply_is_attacker_controlled():
    found = issues(REPLY + "os.system(text)\n")
    assert [i["type"] for i in found] == ["CommandInjection"]
    assert found[0]["owasp"] == "LLM05:2025 Improper Output Handling"
    assert "prompt injection" in found[0]["message"]


def test_tool_argument_is_attacker_controlled():
    code = ("import os\nfrom mcp.server.fastmcp import FastMCP, Context\nmcp = FastMCP('x')\n"
            "@mcp.tool()\ndef ping(host: str, n: int, ctx: Context):\n    {}\n")
    found = issues(code.format("os.system('ping ' + host)"))
    assert found[0]["owasp"] == "LLM06:2025 Excessive Agency"
    assert found[0]["sources"] == ["AI tool argument 'host'"]
    # validated numbers and what the framework injects are not the model's choice
    assert "CommandInjection" not in kinds(code.format("os.system(f'ping -c {n} localhost')"))
    assert "CommandInjection" not in kinds(code.format("os.system('echo ' + ctx.request_id)"))


@pytest.mark.parametrize("server, register", [
    ("from mcp.server.fastmcp import FastMCP as Server", "app.add_tool(ping)"),
    ("from mcp.server.mcpserver import MCPServer as Server", "app.tool()(ping)"),  # mcp 2.x name
])
def test_tools_registered_by_call(server, register):
    code = f"import os\n{server}\napp = Server('x')\ndef ping(host):\n    os.system('ping ' + host)\n"
    assert kinds(code + register + "\n") == ["CommandInjection"]
    assert "CommandInjection" not in kinds(code)


@pytest.mark.parametrize("code", [
    "from sklearn.svm import SVC\nm = SVC()\nopen(m.predict([1]))\n",
    "from twilio.rest import Client\nc = Client()\nm = c.messages.create(to='1', body='x')\nopen(m.sid)\n",
    "import subprocess\nopen(subprocess.run(['ls']).stdout)\n",
    "def tool(f):\n    return f\n@tool\ndef read(p):\n    return open(p)\n",
])
def test_other_libraries_are_not_mistaken_for_ai(code):
    assert not any(i.get("owasp") for i in issues(code))


def test_reply_followed_across_files():
    files = {"llm.py": "import anthropic\nc = anthropic.Anthropic()\ndef ask(q):\n"
                       "    return c.messages.create(model='m', max_tokens=9, messages=[]).content[0].text\n",
             "main.py": "from llm import ask\neval(ask('2+2'))\n"}
    found = detect_project(files, ".")["main.py"]["issues"]
    assert [i["type"] for i in found] == ["EvalTainted"]


def test_only_the_model_is_hostile_in_the_replay():
    code = ("from openai import OpenAI\nclient = OpenAI()\ndef solve(question):\n"
            "    r = client.responses.create(model='m', input=question)\n    return eval(r.output_text)\n")
    assert confirm(code, issues(code))[0].status == CONFIRMED
    checked = code.replace("return eval(r.output_text)",
                           "t = r.output_text\n    if not t.isdigit():\n        return None\n    return eval(t)")
    results = confirm(checked, [{"type": "EvalUsage", "line": 8}])
    assert results[0].status == NOT_REPRODUCED


def test_code_block_reply_is_replayed():
    code = ("import re\nfrom openai import OpenAI\nr = OpenAI().chat.completions.create(model='m', messages=[])\n"
            "exec(re.search(r'```python\\n(.*?)```', r.choices[0].message.content, re.S).group(1))\n")
    assert confirm(code, issues(code))[0].status == CONFIRMED


def _cases():
    for split in ("dev", "holdout"):
        for name in sorted(os.listdir(os.path.join(CASES, split))):
            yield split, name


@pytest.mark.parametrize("split, name", list(_cases()))
def test_labelled_agent_cases(split, name):
    with open(os.path.join(CASES, split, name), encoding="utf-8") as f:
        found = issues(f.read())
    assert bool([i for i in found if i.get("owasp")]) is name.startswith("vuln")


@pytest.mark.parametrize("url, reported", [
    ('f"https://api.example.com/users/{x}"', False),
    ('os.environ["BASE"] + "/users/" + x', False),
    ('"https://api.example.com" + x', True),  # x = "@evil.example" or ".evil.example"
    ('f"https://{x}.example.com/"', True),
    ("x", True),
])
def test_ssrf_needs_control_of_the_host(url, reported):
    direct = f"import os, requests\nx = input()\nrequests.get({url})\n"
    via_name = f"import os, requests\nx = input()\nu = {url}\nrequests.get(u)\n"
    assert ("SSRF" in kinds(direct)) is reported
    assert ("SSRF" in kinds(via_name)) is reported


def test_execute_on_a_sandbox_is_not_sql():
    assert kinds("sandbox.execute(input())\n") == []
    assert kinds("cursor.execute(input())\n") == ["SQLInjection"]
