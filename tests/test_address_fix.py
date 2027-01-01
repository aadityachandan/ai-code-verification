"""Fetching an address that a user chose: the automatic fix and what the scanner says about such checks."""

import ipaddress
import socket
import types

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.repair.repair_loop import RepairAgent
from aiverify.repair.rules import PUBLIC_REDIRECT, PUBLIC_URL

AVATAR = "import requests\n\n\ndef avatar(url: str) -> bytes:\n    return {}\n"


def kinds(code):
    return [i["type"] for i in detect_issues(code)["issues"] if i["type"].startswith("SSRF")]


def repaired(code):
    return RepairAgent(use_ai=False, check_exploit=True).run(code, detect_issues(code)["issues"])


@pytest.fixture
def helpers(monkeypatch):
    names = {"shop.test": "93.184.215.14", "inside.test": "10.0.0.5", "localhost": "127.0.0.1", "mapped.test": "::ffff:169.254.169.254"}
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a: [(2, 1, 6, "", (names.get(host, host), 0))])
    import urllib.parse
    ns = {"socket": socket, "ipaddress": ipaddress, "urllib": types.SimpleNamespace(parse=urllib.parse)}
    exec(PUBLIC_URL + PUBLIC_REDIRECT, ns)
    return ns


def test_only_public_addresses_pass(helpers):
    check = helpers["_public_url"]
    assert check("https://shop.test/logo.png") == "https://shop.test/logo.png"
    for bad in ("http://localhost/", "http://10.0.0.5/", "http://[::1]/", "http://inside.test/", "http://mapped.test/", "http://169.254.169.254/latest",
                "file:///etc/passwd", "//shop.test/", "shop.test", "http://shop.test\\@10.0.0.5/", ""):
        with pytest.raises(ValueError):
            check(bad)


def test_a_redirect_is_checked_before_it_is_followed(helpers):
    hook = helpers["_public_redirect"]
    answer = lambda to: types.SimpleNamespace(is_redirect=to is not None, url="http://shop.test/a", headers={"location": to})  # noqa: E731
    for fine in (None, "/b", "https://shop.test/b"):
        hook(answer(fine), timeout=5)
    with pytest.raises(ValueError):
        hook(answer("http://10.0.0.5/admin"))


@pytest.mark.parametrize("call", ["requests.get(url, timeout=5).content", "requests.request('GET', url).content", "requests.post(url=url).content"])
def test_fix_is_verified(call):
    result = repaired(AVATAR.format(call))
    assert result.status == "VERIFIED", result.findings
    assert "_public_url(url)" in result.fixed_code and "hooks={'response': _public_redirect}" in result.fixed_code


def test_sessions_and_httpx():
    session = "import requests\n\nsession = requests.Session()\n\n\ndef avatar(url: str):\n    return session.get(url).content\n"
    assert repaired(session).status == "VERIFIED"
    httpx = AVATAR.replace("requests", "httpx")
    fixed = repaired(httpx.format("httpx.get(url).content"))  # does not follow redirects unless asked to
    assert fixed.status == "VERIFIED" and "hooks" not in fixed.fixed_code
    assert repaired(httpx.format("httpx.get(url, follow_redirects=True).content")).status != "VERIFIED"


def test_checking_only_the_first_address_is_reported():
    helper = "import ipaddress\nimport socket\nimport urllib.parse\n" + PUBLIC_URL
    code = helper + AVATAR
    assert kinds(code.format("requests.get(_public_url(url)).content")) == ["SSRFRisk"]
    assert kinds(code.format("requests.get(_public_url(url), allow_redirects=False).content")) == []
    page = helper + "import requests\nfrom flask import Flask, request\napp = Flask(__name__)\n\n\n@app.get('/x')\ndef x():\n    return requests.get(_public_url(request.args['u']){}).text\n"
    assert kinds(page.format("")) == ["SSRFRisk"] and kinds(page.format(", allow_redirects=False")) == []
