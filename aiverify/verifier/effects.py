"""Does the fixed program still do its job?

The original and the patched program get the same harmless input, and the commands, queries, files, addresses
and pages that come out are compared. Without this, a "fix" passes every attack by running `echo done` instead
of the command, by reading another table, or by refusing everybody.

Many good fixes refuse input that the original accepted. So it is enough that for at least one harmless input
the patch does exactly what the original does. If that only holds for values from a list in the patch itself
(LISTED), nobody but the developer can say whether the list is right.

The programs run in the same sandbox as the attacks (exploit_harness.py): nothing is executed, only written down.
"""

from __future__ import annotations

import ast
import base64
import json
import os
import pickle
import posixpath
import re
import shlex
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from aiverify.detectors.ai_sources import AI_PACKAGES
from aiverify.verifier import attacks
from aiverify.verifier.sandbox import run_harness

SAME, LISTED, DIFFERENT, GONE, UNCLEAR, UNSEEN = "same", "listed", "different", "gone", "unclear", "unseen"
_WORST = (GONE, DIFFERENT, UNCLEAR, LISTED, SAME, UNSEEN)

WORD = "aivx7ok"
PLAIN = [WORD, "7341", f"{WORD}.example.com", "93.184.215.14", f"{WORD}@example.com", f"{WORD}.txt",
         f"https://example.com/{WORD}", f"/{WORD}"]
FIRST = {  # tried before PLAIN, where a word alone is not what the program expects
    "ssrf": [f"https://example.com/{WORD}", f"http://example.com/{WORD}", f"https://93.184.215.14/{WORD}"],
    "open_redirect": [f"/{WORD}"],
    "code_injection": ["7341", "[73, 41]", f"'{WORD}'", "7300 + 41"],
    "xxe": [f"<r>{WORD}</r>"],
}
# What the program did is what it returned and printed, not which function it called.
# What a program of this kind has to accept: file names have an extension, and who calls eval() wants to calculate.
TYPICAL = {"path_traversal": f"{WORD}.txt", "command_injection": f"{WORD}.example.com", "code_injection": "7300 + 41"}
BY_OUTCOME = {"code_injection", "deserialization", "xss", "template_injection"}
DOES = {"command_injection": "runs", "sql_injection": "sends", "path_traversal": "opens", "ssrf": "requests",
        "open_redirect": "redirects to", "xxe": "parses"}
CRASH = ("ImportError", "ModuleNotFoundError", "NameError", "UnboundLocalError", "AttributeError")
LIMIT = 24


@dataclass
class Comparison:
    status: str
    message: str = ""
    accepted: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    units: dict[str, str] = field(default_factory=dict)  # function ("" for the module) -> status


# -------------------------------------------------------------- input --

def _from_checks(code: str) -> tuple[list[str], list[str]]:
    """What the checks of this code let through: (text that fits a pattern or a prefix, values it lists itself)"""
    pre, suf, other = attacks._constants(code)
    fits, listed = [], list(other)
    for n in ast.walk(ast.parse(code)):
        if isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str) and (
                n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")) in ("match", "search", "compile", "fullmatch"):
            fits.append(attacks._matching_text(n.args[0].value) or "")
        parts = n.keys if isinstance(n, ast.Dict) else n.elts if isinstance(n, (ast.Set, ast.List, ast.Tuple)) else \
            [n.value] if isinstance(n, ast.MatchValue) else []
        listed += [str(p.value) for p in parts if isinstance(p, ast.Constant) and isinstance(p.value, (str, int)) and not isinstance(p.value, bool)]
    starts, ends = sorted(pre - set(fits))[:4], sorted(suf)[:4]
    around = [p + WORD + e for p in starts for e in ("", *ends[:1])] + [WORD + e for e in ends]
    hosts = [w for w in dict.fromkeys(listed) if re.fullmatch(r"[\w-]+(\.[\w-]+)+", w)][:3]
    # https://api.example.com/ + anything still means one host that the patch names
    names_host = [w for w in around if re.search(r"\w\.\w", w.replace(WORD, ""))]
    listed = [w for w in around if w in names_host] + starts + sorted(set(listed)) + [f"{s}://{h}/{WORD}" for h in hosts for s in ("https", "http")]

    def clean(words):
        return [w for w in dict.fromkeys(words) if re.fullmatch(r"[\w/][\w.:/@+-]{0,79}", w)]
    return clean([*fits, *(w for w in around if w not in names_host)]), clean(listed)


def _saved_data(code: str) -> list[str]:
    """The same harmless data as JSON (which YAML can read too) and as a pickle, plain and encoded. It has the fields
    that the program asks for: session["name"], session.get("name")."""
    names = [n.slice if isinstance(n, ast.Subscript) else n.args[0] for n in ast.walk(ast.parse(code))
             if isinstance(n, ast.Subscript) or isinstance(n, ast.Call) and n.args and isinstance(n.func, ast.Attribute) and n.func.attr == "get"]
    data = {n.value: WORD for n in names if isinstance(n, ast.Constant) and isinstance(n.value, str)} | {WORD: 7341}
    as_json, as_pickle = json.dumps(data).encode(), pickle.dumps(data, protocol=0)  # protocol 0 is text
    return [as_json.decode(), as_pickle.decode("latin-1"), base64.b64encode(as_pickle).decode(), as_pickle.hex(), base64.b64encode(as_json).decode()]


def _formulas(code: str) -> list[str]:
    """For eval(text, {"x": x}): text that uses the names the program offers."""
    names = [k.value for n in ast.walk(ast.parse(code)) if isinstance(n, ast.Dict) for k in n.keys
             if isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value.isidentifier() and not k.value.startswith("_")]
    return [f"{name} + 41" for name in dict.fromkeys(names)][:3]


def harmless(category: str, original: str, patched: str) -> tuple[list[str], set[str]]:
    """Input for both programs, and which of it only comes from a list in the patch."""
    usual = (_saved_data(original) if category == "deserialization" else FIRST.get(category, [])) + PLAIN
    usual = (_formulas(original) if category == "code_injection" else []) + usual
    old_fits, old_listed = _from_checks(original)
    fits, listed = _from_checks(patched)
    known = list(dict.fromkeys(usual + fits + old_fits + old_listed))[:LIMIT - 8]
    if category == "path_traversal":
        known, listed = ([w for w in words if not w.endswith("/")] for words in (known, listed))  # a folder is not a file
    listed = [w for w in listed if w not in known][:LIMIT - len(known)]
    return known + listed, set(listed)


# ------------------------------------------------- the same thing, written differently --

def _simple_commands(line: str) -> list[tuple]:
    """The commands in a line for the shell, without redirections: a | b > c -> (a,), (b,)"""
    line = re.sub(r"\s\d?>{1,2}\s*(?:&\d|[^\s;|&]+)", " ", " " + line.replace("\n", " ; "))
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split, lexer.commenters = True, ""
    out, now = [], []
    try:
        for token in lexer:
            if token and set(token) <= set("();<>|&"):
                out, now = out + [now], []
            else:
                now.append(token)
    except ValueError:  # an open quote
        return [("?", line)]
    return [tuple(c) for c in (*out, now) if c]


def _command(value, shell: bool) -> list[tuple]:
    if isinstance(value, str):
        commands = _simple_commands(value)
    else:
        name = posixpath.basename((value or [""])[0].replace("\\", "/")).lower()
        scripts = [b for a, b in zip(value[1:], value[2:]) if a in ("-c", "-lc", "/c", "/C", "-Command")]
        commands = _simple_commands(scripts[0]) if name in attacks._SHELLS and scripts else [tuple(value)] if value else []
    out = []
    for c in commands:
        program = posixpath.basename(c[0].replace("\\", "/")).lower().removesuffix(".exe")
        out.append((program, *(a for a in c[1:] if a != "--")))
    return out


_SQL = re.compile(r"""\s+|--[^\n]*|/\*.*?\*/|::\w+|(?P<text>'(?:[^']|'')*'|"(?:[^"]|"")*"|`[^`]*`|\[\w[^\]]*\])"""
                  r"""|%\((?P<named>\w+)\)s|[:@$](?P<bound>\w+)|(?P<next>\?\d*|%s)|(?P<word>[\w.]+)|(?P<sign>\|\||[^\s\w])""", re.S)


def _query(text: str, params) -> tuple:
    """The words of a query with its values filled in, so that `name = 'x'` equals `name = ?` with x."""
    values = iter(params if isinstance(params, list) else [])
    out: list[tuple[str, str]] = []
    for m in _SQL.finditer(text):
        kind = m.lastgroup
        if kind == "text":
            q = m["text"]
            out.append(("value", q[1:-1].replace(q[0] * 2, q[0])))
        elif kind in ("named", "bound", "next"):
            key = m["named"] or m["bound"] or ""
            if isinstance(params, dict):
                v = params.get(key)
            elif kind == "bound" and key.isdigit() and isinstance(params, list):
                v = params[int(key) - 1] if 0 < int(key) <= len(params) else None
            else:
                v = next(values, None)
            out.append(("value", v) if v is not None else ("sign", m[0]))
        elif kind:
            out.append((kind, m[kind]))
    joined: list[tuple[str, str]] = []
    for kind, token in out:  # '%' || ? || '%'
        if kind == "value" and len(joined) > 1 and joined[-1][1] == "||" and joined[-2][0] == "value":
            joined.pop()
            token = joined.pop()[1] + token
        joined.append((kind, token))
    words = [re.sub(r"^(\d+)\.0+$", r"\1", t.lower()) for _, t in joined]
    while words and words[-1] == ";":
        words.pop()
    if len(words) > 2 and words[-2] == "escape":
        del words[-2:]
    return tuple(words)


def _path(value: str) -> str:
    v = re.sub(r"^(?:\\\\\?\\)?[A-Za-z]:", "", value).replace("\\", "/") if os.name == "nt" else value
    return posixpath.normpath(posixpath.join("/aivx-cwd", v))


def _address(value: str) -> str:
    try:
        u = urlsplit(value.strip())
        return f"{u.scheme.lower()}://{(u.netloc or '').lower()}{u.path or '/'}{'?' + u.query if u.query else ''}"
    except ValueError:
        return value


def _text(value: str) -> str:
    text = " ".join(value.replace("'", '"').split())
    try:
        number = float(text)  # 7341 and 7341.0
        return repr(int(number)) if number.is_integer() else repr(number)
    except (ValueError, OverflowError):
        return text


def _show(category: str, item) -> str:
    text = " ".join(item) if isinstance(item, tuple) else str(item).removeprefix("/aivx-cwd/")
    return "`" + (text if len(text) <= 110 else text[:107] + "...") + "`"


# File functions that do what a command does.
_LIKE_COMMAND = {"rm": {"os.remove", "os.unlink", "os.rmdir", "Path.unlink", "Path.rmdir", "shutil.rmtree"},
                 "del": {"os.remove", "os.unlink", "Path.unlink"}, "rmdir": {"os.rmdir", "Path.rmdir", "shutil.rmtree"},
                 "mkdir": {"os.mkdir", "os.makedirs"}, "cat": {"open", "Path.read_text", "Path.read_bytes"},
                 "type": {"open", "Path.read_text", "Path.read_bytes"}, "touch": {"open", "Path.write_text", "Path.write_bytes"},
                 "cp": {"shutil.copy", "shutil.copyfile"}, "mv": {"shutil.move", "os.rename", "os.replace"},
                 "chmod": {"os.chmod"}, "ls": {"os.listdir", "os.scandir", "Path.iterdir"}, "dir": {"os.listdir", "os.scandir", "Path.iterdir"}}


# ------------------------------------------------------------ comparing --

def _observe(programs: list[str], category: str, inputs: list[list[str]], functions: list[str], timeout: float, fields: dict) -> list:
    """What each program did for each of its inputs, or None if it did not end."""
    from aiverify.verifier.exploit import _reply_formats
    requests = [{"code": code, "category": category, "functions": functions, "payloads": values, "effect": True, "fields": fields,
                 "wrap": _reply_formats(code)[-1], "ai_modules": sorted(AI_PACKAGES)} for code, values in zip(programs, inputs)]
    out = []
    for r in run_harness("exploit_harness.py", requests, timeout):
        try:
            out.append(None if r["timeout"] else json.loads(r["out"].strip().splitlines()[-1]))
        except (json.JSONDecodeError, IndexError):
            out.append(None)
    return out


def _did(run: dict, unit: str, category: str) -> Counter:
    """The effects of one function (or of the module, "") for one input."""
    did: Counter = Counter()
    if category in BY_OUTCOME:
        if any(e.startswith(f"{unit}():" if unit else "module:") for e in run["errors"]):
            return did  # it failed on this input
        outcome = run["outcomes"].get(unit, {})
        shown = [v for v in (outcome.get("ret"), *(outcome.get("out") or "").splitlines()) if v]
        did.update(map(_text, shown or outcome.get("vars", {}).values()))  # what a script computes counts if it shows nothing
        return did
    for r in run["records"]:
        v = r.get("value")
        if r["kind"] != category or r["unit"] != unit or v in (None, "", []):
            continue
        if category == "command_injection":
            did.update(c for c in _command(v, r["shell"]) if c[0] != "cd" or len(c) < 2)
            did.update({("in the folder", c[1]) for c in _command(v, r["shell"]) if c[0] == "cd" and len(c) > 1} | ({("in the folder", r["cwd"])} if r.get("cwd") else set()))
            continue
        v = " ".join(v) if isinstance(v, list) else v
        did[_query(v, r.get("params")) if category == "sql_injection" else
            {"path_traversal": _path, "ssrf": _address}.get(category, _text)(v)] += 1
    return did


def _done_otherwise(wanted: Counter, run: dict, unit: str) -> bool:
    """`rm FILE` became os.remove(FILE)."""
    calls = {(r["sink"], _path(str(r["value"]))) for r in run["records"] if r["unit"] == unit and r["kind"] in ("path_traversal", "other")}
    for command in wanted:
        operands = [a for a in command[1:] if not a.startswith("-")]
        if not operands or not any((f, _path(operands[0])) in calls for f in _LIKE_COMMAND.get(command[0], ())):
            return False
    return bool(wanted)


def _operation(category: str, item) -> tuple:
    """What stays the same when only details of a command or query change: the program, or the verb and the tables."""
    if category == "command_injection":
        return item[:1]
    if category == "sql_injection":
        return item[:1] + tuple(b for a, b in zip(item, item[1:]) if a in ("from", "into", "update", "join", "table"))
    return ()


def _uses(run: dict, unit: str, value: str) -> set:
    """Every place where the input shows up."""
    seen = {(r["kind"], str(r["value"])) for r in run["records"] if r["unit"] == unit and value in str(r["value"])}
    outcome = run["outcomes"].get(unit, {})
    return seen | {("text", line) for line in (outcome.get("ret") or "", *(outcome.get("out") or "").splitlines()) if value in line}


def _compare_unit(unit: str, category: str, inputs: list[str], listed: set, old: list[dict], again: list[dict], new: list[dict]) -> Comparison:
    """One function (or the module, ""). `old` and `again` are two runs of the original."""
    # Only what happens every time, and depends on the input, has to stay.
    before = [_did(a, unit, category) & _did(b, unit, category) for a, b in zip(old, again)]
    always = set.intersection(*(set(d) for d in before)) if len(before) > 1 else set()
    wanted = [Counter({k: n for k, n in d.items() if k not in always}) for d in before]
    if category in BY_OUTCOME and category != "code_injection":
        wanted = [d if any(mark in str(k) for k in d for mark in (value, WORD)) else Counter() for d, value in zip(wanted, inputs)]
    asked = [n for n, d in enumerate(wanted) if d]
    if not asked:
        return Comparison(UNSEEN)
    after = [Counter({k: n for k, n in _did(run, unit, category).items() if k not in always}) for run in new]
    constant = set.intersection(*(set(after[n]) for n in asked)) if len(asked) > 1 else set()  # the same whatever the input is

    def fits(n):
        return not wanted[n] - after[n] and not set(wanted[n]) <= constant or \
            category == "command_injection" and _done_otherwise(wanted[n], new[n], unit)
    accepted, refused = [inputs[n] for n in asked if fits(n)], [inputs[n] for n in asked if not fits(n)]
    if not accepted:
        return _what_instead(unit, category, inputs, asked, wanted, after, constant, old, new)
    formula = next((v for v in refused if v.endswith(" + 41") and not v[0].isdigit()), None)
    if formula:
        return Comparison(UNCLEAR, f"The original can calculate {formula!r}, the patch no longer can", accepted, refused)
    typical = inputs[0] if category == "deserialization" else TYPICAL.get(category)
    if typical in refused and not set(accepted) <= listed:
        return Comparison(UNCLEAR, f"The original accepts ordinary input such as {typical!r}, the patch refuses it", accepted, refused)
    if set(accepted) <= listed:
        return Comparison(LISTED, "Only values from a list in the patch itself still work, such as "
                          + ", ".join(map(repr, accepted[:3])) + ". Check that this list is right", accepted, refused)
    return Comparison(SAME, "", accepted, refused)


def _what_instead(unit, category, inputs, asked, wanted, after, constant, old, new) -> Comparison:
    """For no harmless input does the patch do what the original does. What does it do?"""
    does, where = DOES.get(category, "answers"), f"{unit}() " if unit else ""

    def text(n):
        return (f"For the harmless input {inputs[n]!r} the original {where}{does} {_show(category, next(iter(wanted[n])))}, the patch ")
    crashes = [{e for e in run["errors"] if e.startswith((f"{unit}():", "module:"))} for run in new]
    broken = [e for e in set.intersection(*crashes) if any(c in e for c in CRASH)]
    if broken and not any(broken[0] in run["errors"] for run in old):
        return Comparison(UNCLEAR, f"{text(asked[0])}could not be run here ({broken[0]})")
    changed = [n for n in asked if after[n]]
    if changed:
        used = [n for n in changed if any(inputs[n] in str(k) for k in after[n] if k not in constant)]
        n = (used or changed)[0]
        related = {_operation(category, k) for k in wanted[n]} & {_operation(category, k) for k in after[n]}
        shown = next((k for k in after[n] if inputs[n] in str(k)), next(iter(after[n])))
        return Comparison(UNCLEAR if related and used else DIFFERENT, f"{text(n)}{does} {_show(category, shown)}")
    if category == "deserialization" and any(not wanted[n] - d for n in asked for d in after):
        return Comparison(UNCLEAR, "The patch reads another format, so data that was saved in the old one can no longer be read")
    if any(_uses(new[n], unit, inputs[n]) - _uses(old[n], unit, inputs[n]) for n in asked):
        return Comparison(UNCLEAR, f"{text(asked[0])}does something else with it that cannot be compared")
    return Comparison(GONE, f"{text(asked[0])}does nothing of the kind")


def compare(original: str, patched: str, category: str, functions: list[str], timeout: float = 20.0) -> Comparison:
    """Compare what the two programs do with harmless input at the calls of this vulnerability class."""
    inputs, listed = harmless(category, original, patched)
    from aiverify.verifier.exploit import expected_fields
    fields = expected_fields(original)
    for given in ([{}, fields] if fields else [{}]):  # then as a request that passes the login
        old, new = _observe([original, patched], category, [inputs * 2, inputs], functions, timeout, given)
        if old is None or new is None:
            return Comparison(UNSEEN if old is None else UNCLEAR, "" if old is None else "The patch did not finish on harmless input")
        n = len(inputs)
        results = {unit: _compare_unit(unit, category, inputs, listed, old[:n], old[n:], new) for unit in ("", *functions)}
        if any(r.status != UNSEEN for r in results.values()):
            break
    worst = min(results.values(), key=lambda r: _WORST.index(r.status))
    return Comparison(worst.status, worst.message, worst.accepted, worst.refused, {u: r.status for u, r in results.items()})
