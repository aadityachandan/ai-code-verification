"""SSRF: requests to an address that somebody else chooses."""

import ast

import pytest

from aiverify.analyzer.engine import detect_issues
from aiverify.detectors.security_detector import Project

FETCH = "import requests\n\n\ndef load(url):\n    return requests.get(url, timeout=5).content\n"


def ssrf(code):
    return [(i["type"], i["severity"]) for i in detect_issues(code)["issues"] if "SSRF" in i["type"]]


@pytest.mark.parametrize("code", [
    FETCH,
    "import requests\n\n\ndef load(*, url):\n    return requests.get(url)\n",
    # only the scheme is checked, so http://127.0.0.1/ still works
    "import requests\n\n\ndef load(url):\n    if not url.startswith(('http://', 'https://')):\n        raise ValueError(url)\n    return requests.get(url)\n",
    # through a helper
    "import requests\n\n\ndef _get(url):\n    return requests.get(url)\n\n\ndef load(address):\n    return _get(address).content\n",
    # through a session
    "import requests\n\nsession = requests.Session()\n\n\ndef load(url):\n    return session.get(url)\n",
    "import aiohttp\n\n\nasync def load(url):\n    async with aiohttp.ClientSession() as http:\n        async with http.get(url) as r:\n            return await r.text()\n",
    "import httpx\n\n\nasync def load(http: httpx.AsyncClient, url):\n    return await http.get(url)\n",
    "import requests\n\n\nclass Loader:\n    def load(self, url):\n        return requests.get(url)\n",
])
def test_an_address_nobody_checked_is_a_risk(code):
    assert ssrf(code) == [("SSRFRisk", "MEDIUM")]


@pytest.mark.parametrize("code", [
    FETCH + "\n\nload('https://api.example.com/feed')\n",  # we see who calls it
    "import requests\n\n\ndef _get(url):\n    return requests.get(url)\n\n\ndef feed():\n    return _get('https://api.example.com/feed')\n",
    "import requests\n\n\ndef ping(base):\n    return requests.get(base + '/health')\n",  # the program's own server
    "import requests\n\n\ndef load(url='https://api.example.com/feed'):\n    return requests.get(url)\n",
    "import requests\n\n\ndef load(url):\n    url = 'https://api.example.com/' + url\n    return requests.get(url)\n",
    "import requests\nfrom urllib.parse import urlparse\n\n\ndef load(url):\n    if urlparse(url).hostname not in {'example.com'}:\n        raise ValueError(url)\n    return requests.get(url)\n",
    "import requests\n\n\ndef load(url):\n    if not url.startswith('https://api.example.com/'):\n        raise ValueError(url)\n    return requests.get(url)\n",
    "import ipaddress\nimport socket\nfrom urllib.parse import urlparse\n\nimport requests\n\n\ndef load(url):\n"
    "    if not ipaddress.ip_address(socket.gethostbyname(urlparse(url).hostname)).is_global:\n        raise ValueError(url)\n    return requests.get(url, allow_redirects=False)\n",
    "def load(url):\n    session = {}\n    return session.get(url)\n",  # a dictionary
])
def test_a_known_or_checked_address_is_not(code):
    assert ssrf(code) == []


def test_checking_only_the_scheme_does_not_stop_a_real_attack():
    code = "import requests\nfrom flask import request\n\n\ndef load():\n    url = request.args['url']\n    if url.startswith('https://'):\n        return requests.get(url).text\n"
    assert ssrf(code) == [("SSRF", "CRITICAL")]


@pytest.mark.parametrize("caller, expected", [
    ("from net import load\n\nload('https://api.example.com/feed')\n", []),
    ("from net import load\n\n\ndef preview(link):\n    return load(link)\n", ["SSRFRisk"]),
    ("from flask import request\nfrom net import load\n\n\ndef preview():\n    return load(request.args['link'])\n", ["SSRF"]),
])
def test_calls_from_other_files_count(caller, expected):
    out = Project({"net": ast.parse(FETCH), "app": ast.parse(caller)}).run()
    assert [i["type"] for i in out["net"].issues if "SSRF" in i["type"]] == expected
