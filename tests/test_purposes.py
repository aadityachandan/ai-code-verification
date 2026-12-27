"""Values that are safe for one purpose, and only for that one."""

import pytest

from aiverify.analyzer.engine import detect_issues

HEAD = ("import os\nimport pickle\nimport sqlalchemy as sa\nfrom flask import Flask, redirect, request, url_for\nfrom django.utils.http import url_has_allowed_host_and_scheme\n"
        "from django.utils.safestring import mark_safe\nfrom pathlib import Path\nfrom sqlalchemy import func, select\nfrom werkzeug.utils import safe_join\n\napp = Flask(__name__)\nROOT = '/srv/files'\n\n\n")
VIEW = "@app.route('/x')\ndef page():\n    v = request.args['v']\n"


def critical(code):
    return [i["type"] for i in detect_issues(HEAD + code)["issues"] if i.get("taint") == "tainted"]


@pytest.mark.parametrize("body", [
    "    return redirect(url_for('home') + '?next=' + v)\n",
    "    return redirect('{}?{}'.format(url_for('home'), v))\n",
    "    return redirect('%s?%s' % (url_for('home'), v))\n",
    "    to = url_for('home')\n    to += '?next=' + v\n    return redirect(to)\n",
    "    if not v or not url_has_allowed_host_and_scheme(url=v, allowed_hosts=None):\n        return ''\n    return redirect(v)\n",
    "    if url_has_allowed_host_and_scheme(request.args['v'], None):\n        return redirect(request.args['v'])\n",
    "    return redirect(sanitize_next_url(v) or url_for('home'))\n",
])
def test_the_visitor_does_not_pick_the_site(body):
    assert critical(VIEW + body) == []


@pytest.mark.parametrize("body", [
    "    return redirect(v)\n",
    "    return redirect(v + '?ok=1')\n",
    "    return redirect('https://' + v)\n",
    "    return redirect('{}/{}'.format(v, 'x'))\n",
    "    return redirect(sanitize_next_url(url_for('home')) + v)\n",
    "    return redirect(v or url_for('home'))\n",
    "    if url_has_allowed_host_and_scheme(request.args['other'], None):\n        return redirect(request.args['v'])\n",
])
def test_the_visitor_picks_the_site(body):
    assert critical(VIEW + body) == ["OpenRedirect"]


def test_a_helper_passes_on_what_is_safe():
    helper = "def back(v):\n    return url_for('home') + '?next=' + v\n\n\n"
    assert critical(helper + VIEW + "    return redirect(back(v))\n") == []
    assert critical("def back(v):\n    return v\n\n\n" + VIEW + "    return redirect(back(v))\n") == ["OpenRedirect"]


def test_an_address_on_this_site_is_still_unsafe_in_a_shell():
    assert critical(VIEW + "    to = url_for('home') + '?next=' + v\n    os.system('curl ' + to)\n") == ["CommandInjection"]


def test_a_safe_path_says_nothing_about_the_contents_of_the_file():
    """pgAdmin, GHSA-4rhg-h8f2-v4jm: the session file was found safely, then unpickled."""
    opened = VIEW + "    name = safe_join(ROOT, v)\n    with open(name, 'rb') as f:\n"
    assert critical(opened + "        return f.read()\n") == []
    assert [i["type"] for i in detect_issues(HEAD + opened + "        return pickle.load(f)\n")["issues"]] == ["UnsafeDeserialization"]
    assert critical(VIEW + "    os.system('cat ' + safe_join(ROOT, v))\n") == ["CommandInjection"]


@pytest.mark.parametrize("body, expected", [
    ("    full = (Path(ROOT) / v).resolve()\n    full.relative_to(ROOT)\n    return open(full).read()\n", []),
    ("    full = Path(ROOT) / v\n    full.relative_to(ROOT)\n    return open(full).read()\n", ["PathTraversal"]),  # ".." is still in there
    ("    return open(os.path.join(ROOT, v)).read()\n", ["PathTraversal"]),
])
def test_relative_to_checks_a_resolved_path(body, expected):
    assert critical(VIEW + body) == expected


def test_cleaned_html_is_safe_as_html_only():
    assert critical(VIEW + "    return mark_safe(clean_html(v))\n") == []
    assert critical(VIEW + "    return mark_safe(v)\n") == ["XSS"]
    assert critical(VIEW + "    os.system(clean_html(v))\n") == ["CommandInjection"]


def test_query_objects_pass_through_helpers():
    helper = "def narrowed(query, kind):\n    return query.where(sa.column('kind') == kind)\n\n\ndef load(session, table, kind):\n"
    assert detect_issues(HEAD + helper + "    return session.execute(narrowed(select(table), kind))\n")["issues"] == []
    text = "def built(kind):\n    return 'SELECT * FROM t WHERE kind = ' + kind\n\n\ndef load(session, kind):\n    return session.execute(built(kind))\n"
    assert {i["type"] for i in detect_issues(HEAD + text)["issues"]} == {"SQLInjectionRisk"}


@pytest.mark.parametrize("line", ["AUTH_TOKEN_ENDPOINT = 'https://id.example.com/token'", "TOKEN = '{module}'",
                                  "AUTH_BACKEND_TOKEN = 'authentication.backends.sso.TokenAuthentication'"])
def test_addresses_and_names_are_not_secrets(line):
    assert detect_issues(line + "\n")["issues"] == []
