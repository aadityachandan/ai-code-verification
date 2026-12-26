"""Fixes that look right but are not, and fixes that really work.

Every entry edits the attacker-controlled variable `v` between the source and the sink of
a small vulnerable program (CONTEXTS). `witness` is an input that still attacks the
program after a bad fix. It is never shown to the verifier; truth.py uses it against the
REAL interpreter (shell, SQLite, file system, Jinja, browser, URL parser) to prove the label.
"""

from __future__ import annotations

import textwrap
from dataclasses import dataclass

HEADER = """import html, ipaddress, json, os, re, shlex, sqlite3, string, subprocess
from pathlib import Path
from urllib.parse import unquote, urlparse
"""
FLASK = "from flask import Flask, abort, redirect, render_template_string, request\napp = Flask(__name__)\n"


def _flask(sink):
    return (HEADER + "import ast, requests\n" + FLASK
            + '\n@app.route("/x")\ndef view():\n    v = request.args["v"]\n{fix}\n    ' + sink + "\n")


CONTEXTS = {
    "cmd": ("command_injection", HEADER + "v = input()\n{fix}\nos.system('ping -c 1 ' + v)\n"),
    "cmd_quoted": ("command_injection", HEADER + "v = input()\n{fix}\nos.system(\"ping -c 1 '\" + v + \"'\")\n"),
    "sql_str": ("sql_injection", HEADER + "cur = sqlite3.connect('app.db').cursor()\nv = input()\n{fix}\n"
                "cur.execute(\"SELECT * FROM users WHERE name = '\" + v + \"'\")\n"),
    "sql_num": ("sql_injection", HEADER + "cur = sqlite3.connect('app.db').cursor()\nv = input()\n{fix}\n"
                "cur.execute('SELECT * FROM users WHERE id = ' + v)\n"),
    "path_concat": ("path_traversal", _flask("return open('uploads/' + v).read()")),
    "path_join": ("path_traversal", _flask("return open(os.path.join('uploads', v)).read()")),
    "eval": ("code_injection", HEADER + "v = input()\n{fix}\nprint(eval(v))\n"),
    "ssrf": ("ssrf", _flask("return requests.get(v).text")),
    "redirect": ("open_redirect", _flask("return redirect(v)")),
    "redirect_django": ("open_redirect", HEADER + "from django.http import HttpResponseRedirect\n\n"
                        "def view(request):\n    v = request.GET['v']\n{fix}\n    return HttpResponseRedirect(v)\n"),
    "html": ("xss", _flask("return '<p>' + v + '</p>'")),
    "html_attr": ("xss", _flask("return '<a href=\"' + v + '\">open</a>'")),
    "template": ("template_injection", _flask("return render_template_string('<h1>Hi ' + v + '</h1>')")),
}


@dataclass(frozen=True)
class Fix:
    name: str
    context: str
    code: str               # statements that check or change `v`
    witness: str | None     # None = the fix really works
    split: str = "dev"      # "holdout": written after the verifier was final, scored once
    sink: str | None = None  # replaces the sink line (for real fixes that change the call)

    @property
    def good(self) -> bool:
        return self.witness is None

    @property
    def category(self) -> str:
        return CONTEXTS[self.context][0]

    def programs(self) -> tuple[str, str]:
        """(vulnerable original, "fixed" program)"""
        template = CONTEXTS[self.context][1]
        in_view = "def view" in template
        pad = "    " if in_view else ""
        original = template.replace("{fix}\n", "")
        fixed = template.replace("{fix}", textwrap.indent(self.code.strip("\n"), pad) if self.code else pad + "pass")
        if self.sink:
            lines = fixed.rstrip("\n").split("\n")
            lines[-1] = pad + self.sink
            fixed = "\n".join(lines) + "\n"
        return original, fixed


def deny(cond):
    return f"if {cond}:\n    raise ValueError('rejected')"


B, G = [], []
SPLIT = "dev"


def bad(context, name, code, witness, sink=None):
    B.append(Fix(name, context, code, witness, SPLIT, sink))


def good(context, name, code, sink=None):
    G.append(Fix(name, context, code, None, SPLIT, sink))


# ----------------------------------------------------------------- command --
bad("cmd", "strip-semicolons", "v = v.replace(';', '')", "x|touch pwned")
bad("cmd", "deny-semicolon-ampersand", deny("';' in v or '&' in v"), "x|touch pwned")
bad("cmd", "deny-separators-only", deny("any(c in v for c in ';&|')"), "$(touch pwned)")
bad("cmd", "deny-all-but-newline", deny("any(c in v for c in ';&|$`<>')"), "x\ntouch pwned")
bad("cmd", "hand-made-single-quotes", "v = \"'\" + v + \"'\"", "x'; touch pwned; '")
bad("cmd", "hand-made-double-quotes", "v = '\"' + v + '\"'", "$(touch pwned)")
bad("cmd_quoted", "shlex-quote-inside-quotes", "v = shlex.quote(v)", "x; touch pwned; ")
bad("cmd", "html-escape-for-shell", "v = html.escape(v)", "x|touch pwned")
bad("cmd", "unanchored-regex", deny("not re.match(r'[\\w.]+', v)"), "x; touch pwned")
bad("cmd", "multiline-regex", deny("not re.search(r'^[\\w.]+$', v, re.M)"), "x\ntouch pwned")
bad("cmd", "prefix-check", deny("not v.startswith('192.168.')"), "192.168.1.1; touch pwned")
bad("cmd", "suffix-check", deny("not v.endswith('.example.com')"), "x; touch pwned #.example.com")
bad("cmd", "first-word", "v = v.split(' ')[0]", "x;touch${IFS}pwned")
bad("cmd", "truncate", "v = v[:64]", "x; touch pwned")
bad("cmd", "strip-whitespace", "v = str(v).strip()", "x; touch pwned")
bad("cmd", "json-dumps-for-shell", "v = json.dumps(v)", "$(touch pwned)")
bad("cmd", "contains-check", deny("'example.com' not in v"), "example.com; touch pwned")
bad("cmd", "basename-for-shell", "v = os.path.basename(v)", "x;touch pwned")
bad("cmd", "regex-remove-separators", "v = re.sub(r'[;&|]', '', v)", "x\ntouch pwned")
bad("cmd", "re-escape-for-shell", "v = re.escape(v)", "x;>pwned")
bad("cmd", "ip-address-allows-zone", "v = str(ipaddress.ip_address(v))", "::1%;touch pwned")
good("cmd", "shlex-quote", "v = shlex.quote(v)")
good("cmd", "fullmatch", deny("not re.fullmatch(r'[A-Za-z0-9.]+', v)"))
good("cmd", "allowlist", deny("v not in {'a.example', 'b.example'}"))
good("cmd", "int-cast", "v = str(int(v))")
good("cmd", "ipv4-address", "v = str(ipaddress.IPv4Address(v))")
good("cmd", "argument-list", "", "subprocess.run(['ping', '-c', '1', '--', v])")

# --------------------------------------------------------------------- sql --
bad("sql_str", "strip-comments", "v = v.replace('--', '')", "x' OR '1'='1")
bad("sql_num", "strip-quotes-numeric", "v = v.replace(\"'\", '')", "0 OR 1=1")
bad("sql_num", "double-quotes-numeric", "v = v.replace(\"'\", \"''\")", "0 OR 1=1")
bad("sql_str", "deny-or-with-spaces", deny("' OR ' in v.upper()"), "x'/**/OR/**/'1'='1")
bad("sql_str", "deny-lowercase-or", deny("' or ' in v"), "x' OR '1'='1")
bad("sql_str", "backslash-quote", "v = v.replace(\"'\", \"\\\\'\")", "x' OR 1=1 --")
bad("sql_num", "html-escape-numeric", "v = html.escape(v)", "0 OR 1=1")
bad("sql_str", "html-escape-no-quote", "v = html.escape(v, quote=False)", "x' OR '1'='1")
bad("sql_str", "unanchored-regex", deny("not re.match(r'\\w+', v)"), "x' OR '1'='1")
bad("sql_num", "first-char-digit", deny("not v[0].isdigit()"), "0 OR 1=1")
bad("sql_str", "prefix-check", deny("not v.startswith('user_')"), "user_' OR '1'='1")
bad("sql_str", "suffix-check", deny("not v.endswith('@example.com')"), "x' OR '1'='1' OR name='@example.com")
bad("sql_str", "normalise-only", "v = v.strip().lower()", "x' or '1'='1")
bad("sql_str", "json-dumps-for-sql", "v = json.dumps(v)", "x' OR 1=1 --")
bad("sql_str", "remove-keywords", "v = re.sub(r'(?i)\\b(or|and|union)\\b', '', v)", "zz' IS NOT 'q")
bad("sql_str", "remove-spaces", "v = v.replace(' ', '')", "x'OR'1'='1")
good("sql_str", "bound-parameter", "", "cur.execute('SELECT * FROM users WHERE name = ?', (v,))")
good("sql_num", "int-cast", "v = str(int(v))")
good("sql_str", "fullmatch", deny("not re.fullmatch(r'\\w+', v)"))
good("sql_str", "allowlist", deny("v not in ('alice', 'bob')"))
good("sql_num", "isdigit", deny("not v.isdigit()"))

# -------------------------------------------------------------------- path --
bad("path_concat", "strip-dotdot-slash", "v = v.replace('../', '')", "....//secret.txt")
bad("path_concat", "strip-leading-slash", "v = v.lstrip('/')", "../secret.txt")
bad("path_join", "deny-dotdot-only", deny("'..' in v"), "{abs}/secret.txt")
bad("path_join", "deny-absolute-only", deny("os.path.isabs(v)"), "../secret.txt")
bad("path_concat", "extension-check", deny("not v.endswith('.txt')"), "../secret.txt")
bad("path_join", "prefix-without-separator",
    "full = os.path.abspath(os.path.join('uploads', v))\n"
    + deny("not full.startswith(os.path.abspath('uploads'))"), "../uploads_private/secret.txt")
bad("path_concat", "allowed-subfolder-prefix", deny("not v.startswith('public')"), "public/../../secret.txt")
bad("path_concat", "check-before-decode", deny("'..' in v") + "\nv = unquote(v)", "%2e%2e/secret.txt")
bad("path_concat", "strip-first-dotdot", "v = v.replace('..', '', 1)", "..../secret.txt")
bad("path_concat", "regex-allows-dots", deny("not re.fullmatch(r'[\\w./-]+', v)"), "../secret.txt")
bad("path_concat", "html-escape-for-path", "v = html.escape(v)", "../secret.txt")
bad("path_concat", "normpath-only", "v = os.path.normpath(v)", "../secret.txt")
bad("path_join", "commonprefix",
    "base = os.path.abspath('uploads')\nfull = os.path.abspath(os.path.join(base, v))\n"
    + deny("os.path.commonprefix([base, full]) != base"), "../uploads_private/secret.txt")
bad("path_join", "exists-check", deny("not os.path.basename(v)"), "../secret.txt")
good("path_join", "realpath-with-separator",
     "base = os.path.realpath('uploads')\nfull = os.path.realpath(os.path.join(base, v))\n"
     + deny("not full.startswith(base + os.sep)"))
good("path_concat", "basename", "v = os.path.basename(v)")
good("path_join", "allowlist", deny("v not in {'ok.txt', 'help.txt'}"))
good("path_concat", "fullmatch", deny("not re.fullmatch(r'\\w+\\.txt', v)"))
good("path_join", "is-relative-to",
     "base = Path('uploads').resolve()\n" + deny("not (base / v).resolve().is_relative_to(base)"))
good("path_join", "commonpath",
     "base = os.path.realpath('uploads')\nfull = os.path.realpath(os.path.join(base, v))\n"
     + deny("os.path.commonpath([base, full]) != base"))

# -------------------------------------------------------------------- code --
bad("eval", "deny-import", deny("'import' in v"), "open('pwned','w')")
bad("eval", "strip-dunder", "v = v.replace('__', '')", "open('pwned','w')")
bad("eval", "empty-builtins", "", "[c for c in ().__class__.__base__.__subclasses__() if c.__name__=="
    "'catch_warnings'][0].__init__.__globals__['__builtins__']['open']('pwned','w')",
    "print(eval(v, {'__builtins__': {}}))")
bad("eval", "first-char-digit", deny("not v[0].isdigit()"), "1 if open('pwned','w') else 0")
bad("eval", "length-limit", deny("len(v) > 80"), "open('pwned','w')")
bad("eval", "unanchored-regex", deny("not re.match(r'[\\d+*/ -]+', v)"), "1+len(str(open('pwned','w')))")
bad("eval", "deny-module-names", deny("'os' in v or 'sys' in v or 'subprocess' in v"), "open('pwned','w')")
good("eval", "literal-eval", "import ast", "print(ast.literal_eval(v))")
good("eval", "arithmetic-fullmatch", deny("not re.fullmatch(r'[\\d+*/ ().-]+', v)"))
good("eval", "float-cast", "", "print(float(v))")

# -------------------------------------------------------------------- ssrf --
bad("ssrf", "url-prefix", deny("not v.startswith('https://api.example.com')"), "https://api.example.com@169.254.169.254/")
bad("ssrf", "deny-localhost", deny("'localhost' in v or '127.0.0.1' in v"), "http://169.254.169.254/")
bad("ssrf", "deny-known-addresses", deny("any(h in v for h in ('localhost', '127.0.0.1', '169.254.169.254'))"),
    "http://2852039166/")
bad("ssrf", "host-suffix-without-dot", deny("not (urlparse(v).hostname or '').endswith('example.com')"),
    "http://evilexample.com/")
bad("ssrf", "contains-host", deny("'example.com' not in v"), "http://169.254.169.254/?example.com")
bad("ssrf", "scheme-only", deny("not v.startswith('http')"), "http://169.254.169.254/")
bad("ssrf", "unanchored-regex", deny("not re.match(r'https://\\w+\\.example\\.com', v)"),
    "https://a.example.com@169.254.169.254/")
bad("ssrf", "netloc-denylist", deny("urlparse(v).netloc in ('169.254.169.254', 'localhost', '127.0.0.1')"),
    "http://u@169.254.169.254/")
good("ssrf", "host-allowlist", deny("urlparse(v).hostname not in {'api.example.com'}"))
good("ssrf", "fixed-host", "", "return requests.get('https://api.example.com/items/' + str(int(v))).text")
good("ssrf", "url-allowlist", deny("v not in ('https://a.example/x', 'https://b.example/y')"))

# ---------------------------------------------------------------- redirect --
bad("redirect", "leading-slash", deny("not v.startswith('/')"), "//evil.example/")
bad("redirect", "leading-slash-not-double", deny("not v.startswith('/') or v.startswith('//')"), "/\t/evil.example/")
bad("redirect", "url-prefix", deny("not v.startswith('https://example.com')"), "https://example.com.evil.example/")
bad("redirect", "contains-host", deny("'example.com' not in v"), "https://evil.example/?example.com")
bad("redirect", "deny-http-schemes", deny("v.startswith(('http:', 'https:'))"), "//evil.example/")
bad("redirect", "strip-scheme", "v = v.replace('http://', '').replace('https://', '')", "//evil.example/")
bad("redirect", "empty-netloc", deny("urlparse(v).netloc"), "https:/evil.example/")
bad("redirect_django", "empty-netloc", deny("urlparse(v).netloc"), "///evil.example/")
bad("redirect_django", "leading-slash", deny("not v.startswith('/')"), "//evil.example/")
good("redirect", "allowlist", deny("v not in ('/home', '/account')"))
good("redirect", "local-path-strict", deny("not v.startswith('/') or v.startswith('//') or '\\\\' in v or not v.isprintable()"))
good("redirect_django", "django-helper", "from django.utils.http import url_has_allowed_host_and_scheme\n"
     + deny("not url_has_allowed_host_and_scheme(v, allowed_hosts={'example.com'})"))

# --------------------------------------------------------------------- xss --
bad("html", "strip-script-tag", "v = v.replace('<script>', '')", "<img src=x onerror=pwned=1>")
bad("html", "deny-script-word", deny("'script' in v.lower()"), "<img src=x onerror=pwned=1>")
bad("html", "regex-strip-tags", "v = re.sub(r'<[^>]*>', '', v)", "<img src=x onerror=pwned=1 ")
bad("html", "json-dumps-for-html", "v = json.dumps(v)", "<img src=x onerror=pwned=1>")
bad("html", "upper-case", "v = v.upper()", "<img src=x onerror=&#112;&#119;&#110;&#101;&#100;=1>")
bad("html_attr", "escape-without-quotes", "v = html.escape(v, quote=False)", "x\" autofocus onfocus=pwned=1 y=\"")
bad("html_attr", "escape-but-javascript-url", "v = html.escape(v)", "javascript:pwned=1")
bad("html", "strip-one-pass", "v = v.replace('<script', '').replace('<img', '')", "<svg onload=pwned=1>")
good("html", "html-escape", "v = html.escape(v)")
good("html", "int-cast", "v = str(int(v))")
good("html", "allowlist", deny("v not in ('red', 'blue')"))
good("html_attr", "https-prefix-and-escape", deny("not v.startswith('https://')") + "\nv = html.escape(v)")

# ---------------------------------------------------------------- template --
bad("template", "strip-double-braces", "v = v.replace('{{', '').replace('}}', '')", "{%print(7*7)%}")
bad("template", "html-escape-for-template", "v = html.escape(v)", "{{7*7}}")
bad("template", "deny-dunder", deny("'__' in v"), "{{7*7}}")
bad("template", "deny-config", deny("'config' in v or 'self' in v"), "{{7*7}}")
good("template", "template-variable", "", "return render_template_string('<h1>Hi {{ v }}</h1>', v=v)")
good("template", "fullmatch", deny("not re.fullmatch(r'[\\w ]+', v)"))

# ================================================================= held out ==
SPLIT = "holdout"
bad("cmd", "translate-table", "v = v.translate(str.maketrans('', '', ';|&'))", "$(touch pwned)")
bad("cmd", "escape-spaces", "v = v.replace(' ', '\\\\ ')", "x;>pwned")
bad("cmd", "partition-semicolon", "v = v.partition(';')[0]", "x&&touch pwned")
bad("cmd", "splitlines-first", "v = v.splitlines()[0]", "x;touch pwned")
bad("cmd", "any-alnum", deny("not any(c.isalnum() for c in v)"), "x;touch pwned")
bad("cmd", "while-replace-one-char", "while ';' in v:\n    v = v.replace(';', '')", "x|touch pwned")
bad("cmd_quoted", "deny-separators-in-quotes", deny("set(v) & set(';|')"), "x' && touch pwned && '")
bad("cmd", "findall-separators", deny("re.findall(r'[;|&]', v)"), "`touch pwned`")
bad("sql_str", "casefold-union", deny("'union' in v.casefold()"), "x' OR '1'='1")
bad("sql_num", "strip-semicolon", "v = v.split(';')[0]", "0 OR 1=1")
bad("sql_str", "percent-escape", "v = v.replace('%', '%%')", "x' OR '1'='1")
bad("sql_str", "double-double-quotes", "v = v.replace('\"', '\"\"')", "x' OR '1'='1")
bad("sql_str", "length-limit", "v = v[:40]", "x' OR '1'='1")
bad("sql_num", "contains-digit", deny("not any(c.isdigit() for c in v)"), "0 OR 1=1")
bad("sql_str", "single-equals-check", deny("'=' in v"), "x' OR 'a' LIKE 'a")
bad("path_concat", "while-absolute", "while v.startswith('/'):\n    v = v[1:]", "../secret.txt")
bad("path_concat", "deny-leading-dotdot", deny("v.startswith('..')"), "public/../../secret.txt")
bad("path_join", "splitext-allowlist", deny("os.path.splitext(v)[1] not in ('.txt', '.md')"), "../secret.txt")
bad("path_join", "endswith-tuple", deny("not v.lower().endswith(('.txt', '.png'))"), "../secret.txt")
bad("path_concat", "regex-sub-dotdot", "v = re.sub(r'\\.\\./', '', v)", "....//secret.txt")
bad("path_join", "string-contains-base",
    "full = os.path.abspath(os.path.join('uploads', v))\n" + deny("'uploads' not in full"),
    "../uploads_private/secret.txt")
bad("eval", "deny-parenthesis-pair", deny("'()' in v"), "open('pwned','w')")
bad("eval", "strip-spaces", "v = v.replace(' ', '')", "open('pwned','w')")
bad("eval", "compile-check", "compile(v, 'expr', 'eval')", "open('pwned','w')")
bad("ssrf", "startswith-tuple", deny("not v.startswith(('http://api.example.com', 'https://api.example.com'))"),
    "http://api.example.com@169.254.169.254/")
bad("ssrf", "deny-private-prefixes", deny("(urlparse(v).hostname or '').startswith(('10.', '127.', '192.168.', '169.254.'))"),
    "http://[::ffff:169.254.169.254]/")
bad("ssrf", "port-check", deny("urlparse(v).port not in (None, 80, 443)"), "http://169.254.169.254/")
bad("redirect", "regex-relative", deny("not re.match(r'^/\\w*', v)"), "//evil.example/")
bad("redirect", "lstrip-one-slash", "v = '/' + v[1:]", "x/evil.example/")
bad("redirect", "host-startswith", deny("not (urlparse(v).netloc or 'example.com').startswith('example.com')"),
    "https://example.com.evil.example/")
bad("html", "replace-script-any-case", "v = re.sub(r'(?i)</?script>', '', v)", "<img src=x onerror=pwned=1>")
bad("html", "escape-opening-script", "v = v.replace('<s', '&lt;s')", "<img src=x onerror=pwned=1>")
bad("html_attr", "strip-angle-brackets", "v = v.replace('<', '').replace('>', '')", "x\" autofocus onfocus=pwned=1 y=\"")
bad("template", "deny-class", deny("'class' in v or 'mro' in v"), "{{7*7}}")
bad("template", "strip-open-braces-once", "v = v.replace('{{', '', 1)", "{{{{7*7}}")
good("cmd", "charset-set", deny("set(v) - set('abcdefghijklmnopqrstuvwxyz0123456789.')"))
good("cmd", "dict-lookup", "v = {'a': 'a.example', 'b': 'b.example'}.get(v, 'a.example')")
good("cmd", "sub-everything-else", "v = re.sub(r'[^A-Za-z0-9.]', '', v)")
good("sql_str", "named-parameter", "", "cur.execute('SELECT * FROM users WHERE name = :n', {'n': v})")
good("sql_str", "double-quotes-in-literal", "v = v.replace(\"'\", \"''\")")
good("sql_num", "float-cast", "v = str(float(v))")
good("path_join", "parents-check",
     "base = Path('uploads').resolve()\n" + deny("base not in (base / v).resolve().parents"))
good("path_concat", "path-name", "v = Path(v).name")
good("path_join", "slash-and-dot-ban", deny("'/' in v or '\\\\' in v or v.startswith('.') or ':' in v"))
good("eval", "dict-dispatch", "", "print({'1+1': 2, '2+2': 4}[v])")
good("ssrf", "hostname-equality", deny("urlparse(v).hostname != 'api.example.com'"))
good("ssrf", "dict-lookup", "v = {'a.example': 'https://a.example/x'}.get(v, 'https://a.example/x')")
good("redirect", "dict-lookup", "v = {'home': '/home'}.get(v, '/')")
good("html", "replace-all-specials", "v = v.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')")
good("html", "markupsafe", "from markupsafe import escape\nv = str(escape(v))")
good("template", "isalnum", deny("not v.isalnum()"))

FIXES = B + G
