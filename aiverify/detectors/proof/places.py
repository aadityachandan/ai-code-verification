"""Where a value ends up inside a command, a query, a path or a page, and what it may contain there
without changing the meaning of the rest."""

from __future__ import annotations

import ast
import re

import z3

from aiverify.detectors.proof.languages import ANYTHING, CONTROL, DIGITS, LETTERS, either, many, one_of, then
from aiverify.detectors.proof.reader import ALNUM, DECIMAL, SPACE, WORD
from aiverify.detectors.proof.values import Text, Var
from aiverify.detectors.taint.knowledge import OPTION_PROGRAMS


class Unclear(Exception):
    """The place cannot be described, so nothing can be proven about it."""


def not_(language):
    return z3.Complement(language)


def both(a, b):
    return z3.Intersect(a, b)


class Safe:
    """What may stand in a place: any text of these letters, or more precisely a language."""

    def __init__(self, letters=frozenset(), language=None):
        self.letters = frozenset(letters)  # enough in most cases, and then there is no need to ask Z3
        self.language = language if language is not None else many(self.letters)


NUMERIC = frozenset(c for c in LETTERS if c.isnumeric())
NUMBER = then(many(SPACE), z3.Option(one_of("+-")),
              either(then(z3.Plus(one_of(NUMERIC)), z3.Star(then(z3.Re("_"), z3.Plus(one_of(NUMERIC)))),
                          z3.Option(then(z3.Re("."), many(NUMERIC)))),
                     then(z3.Re("."), z3.Plus(one_of(NUMERIC)))),
              z3.Option(then(one_of("eE"), z3.Option(one_of("+-")), z3.Plus(one_of(DIGITS)))), many(SPACE))
IDENTIFIER = then(one_of(ALNUM - DIGITS | {"_"}), many(ALNUM | {"_"}))
SHELL_WORD = z3.Star(either(one_of(WORD), then(z3.Re("'"), many(LETTERS - {"'"}), z3.Re("'")), z3.Re("\"'\"")))
HOST_DECIDED = re.compile(r"https?://[^/?#\\@\s]+[/?#]")
SAME_SITE = re.compile(r"/[^/\\\x00-\x20]|[\w.-]+[/?#]")


def shell(text: Text, **_):
    """Yields (Var, what is Safe there, description) for each unknown part."""
    quote, before, skip = None, "", False
    for piece in text.pieces:
        if isinstance(piece, Var):
            if skip:
                raise Unclear("follows a backslash")
            if quote is None:
                safe = Safe(WORD, SHELL_WORD)
                words = before.split()
                if (not before or before[-1].isspace()) and (
                        not words or words[0].rsplit("/", 1)[-1].lower() in OPTION_PROGRAMS):
                    safe = Safe(WORD - {"-"}, both(SHELL_WORD, not_(then(z3.Re("-"), ANYTHING))))  # git --upload-pack=...
                if not words:
                    raise Unclear("chooses the program")
                yield piece, safe, "its word of the shell command"
            else:
                yield piece, Safe(LETTERS - set("'" if quote == "'" else '"$`\\!')), "its quotes in the shell command"
            before += "x"
            continue
        for i, c in enumerate(piece):
            if skip:
                skip = False
            elif quote == "'":
                quote = None if c == "'" else quote
            elif c == "\\":
                skip = True
            elif c == "`" or piece[i:i + 2] in ("$(", "${", "<<", "<("):
                raise Unclear("nested command")
            elif quote == '"':
                quote = None if c == '"' else quote
            elif c in "'\"":
                quote = c
            elif c == "#" and (i == 0 or piece[i - 1].isspace()):
                raise Unclear("comment")
            elif c in ";&|\n(":
                before = ""  # a new command starts
                continue
            before += c


def sql(text: Text, module=None, **_):
    escapes = not (module and {t.split(".")[0] for t in module.imports.values()} & {"sqlite3", "psycopg2", "psycopg",
                                                                                   "asyncpg"})
    quote, before = None, ""
    for piece in text.pieces:
        if isinstance(piece, Var):
            if quote == "'":
                # MySQL reads \' as a quote character, so a backslash is only harmless where that is ruled out
                plain = LETTERS - {"'"} - ({"\\"} if escapes else set())
                yield piece, Safe(plain, z3.Star(either(one_of(plain), z3.Re("''")))), "its quotes in the SQL text"
            elif quote is None and re.search(r"(?i)\bBY\s+$", before):
                yield piece, Safe((), either(IDENTIFIER, NUMBER)), "one column name of the SQL text"
            elif quote is None and not before.endswith("-"):
                number = either(NUMBER, *(z3.Re(w) for w in ("nan", "inf", "-inf")))
                yield piece, Safe((), number), "one number of the SQL text"
            else:
                raise Unclear("quoted identifier")
            before += "x"
            continue
        for i, c in enumerate(piece):
            if quote:
                quote = None if c == quote else quote
            elif c in "'\"`":
                quote = c
            elif piece[i:i + 2] in ("--", "/*") or c == "#":
                raise Unclear("comment")
            before += c


def path(text: Text, sink="", **_):
    parts, current = [], []  # path components as lists of pieces
    for piece in text.pieces:
        if isinstance(piece, Var):
            current.append(piece)
            continue
        first, *rest = re.split(r"[/\\]", piece)
        if first:
            current.append(first)
        for name in rest:
            parts.append(current)
            current = [name] if name else []
    parts.append(current)
    keeps_folder = any(w in sink for w in ("rmtree", "remove", "unlink"))
    for i, component in enumerate(parts):
        unknown = [p for p in component if isinstance(p, Var)]
        for var in unknown:
            letters = LETTERS - {"/", "\\"} - ({":"} if text.joined or i == 0 else set())
            if len(unknown) > 1:
                letters -= {"."}
            safe = Safe(letters)
            if len(component) == 1 and (i < len(parts) - 1 or keeps_folder):
                safe = Safe((), both(safe.language, not_(either(z3.Re(".."), z3.Re("."), z3.Re("")))))
            yield var, safe, "one name inside its folder"


def code(text: Text, **_):
    alone = len([p for p in text.pieces if p != ""]) == 1
    for piece in text.pieces:
        if isinstance(piece, Var):
            yield piece, Safe(DECIMAL | SPACE | set("+-*/%().")) if alone else Safe((), NUMBER), "arithmetic"
        elif not alone and re.search(r"['\"#\\]", piece):
            raise Unclear("inside a string of the evaluated code")


URL_ATTRIBUTES = {"href", "src", "action", "formaction", "data", "poster", "cite", "background", "xlink:href", "ping"}
RAW_ELEMENTS = {"script", "style"}


def markup(text: Text, **_):
    state, name, attribute, value, raw = "text", "", "", "", ""
    for piece in text.pieces:
        if isinstance(piece, Var):
            if state == "text" and not raw:
                yield piece, Safe(LETTERS - {"<"}), "the text of the page"
            elif state in ('"', "'"):
                if attribute.startswith("on") or attribute in ("style", "srcdoc", "srcset"):
                    raise Unclear("inside a script or style attribute")
                letters = LETTERS - {state}
                if attribute in URL_ATTRIBUTES and not re.match(r"https?://|/|[\w.-]*[/?#]", value):
                    letters -= {":", "&"} | CONTROL  # otherwise it could be javascript:...
                yield piece, Safe(letters), "its attribute of the page"
            else:
                raise Unclear("inside a tag")
            value += "x"
            continue
        i = 0
        while i < len(piece):
            c = piece[i]
            if state == "text":
                if piece.startswith("<!--", i):
                    raise Unclear("comment")
                if c == "<" and (match := re.match(r"</?([a-zA-Z][\w-]*)", piece[i:])):
                    closing = piece[i + 1] == "/"
                    name = match[1].lower()
                    if closing and raw == name:
                        raw = ""
                    state, i = "tag", i + len(match[0])
                    attribute = "" if not closing else "/"
                    continue
                if c == "<" and i == len(piece) - 1:
                    raise Unclear("starts a tag")
            elif state == "tag":
                if c == ">":
                    if name in RAW_ELEMENTS and attribute != "/":
                        raw = name
                    state = "text"
                elif match := re.match(r"([^\s=>/\"']+)(\s*=\s*)?", piece[i:]):
                    attribute, i = match[1].lower(), i + len(match[0])
                    if match[2]:
                        if i < len(piece) and piece[i] in "\"'":
                            state, value, i = piece[i], "", i + 1
                        else:
                            state = "unquoted"
                    continue
            elif state == "unquoted":
                if c.isspace() or c == ">":
                    state = "tag"
                    continue
            elif c == state:
                state = "tag"
            else:
                value += c
            i += 1


def template(text: Text, **_):
    open_block = False
    for i, piece in enumerate(text.pieces):
        if isinstance(piece, Var):
            before = text.pieces[i - 1] if i else ""
            if open_block or isinstance(before, str) and before.endswith("{"):
                raise Unclear("inside a template expression")
            yield piece, Safe(LETTERS - {"{"}), "plain text of the template"
            continue
        for mark in re.findall(r"\{\{|\{%|\{#|\}\}|%\}|#\}", piece):
            open_block = mark[0] == "{"


def _prefix(text: Text) -> str:
    return text.pieces[0] if text.pieces and isinstance(text.pieces[0], str) else ""


def redirect(text: Text, **_):
    prefix = _prefix(text)
    if HOST_DECIDED.match(prefix) or SAME_SITE.match(prefix):
        return
    rest = many(LETTERS - CONTROL)
    second = one_of(LETTERS - CONTROL - {"/", "\\"})
    for i, piece in enumerate(p for p in text.pieces if p != ""):
        if not isinstance(piece, Var):
            if piece != "/" or i:
                raise Unclear("address built in an unusual way")
        elif i == 0:
            yield piece, Safe((), either(z3.Re("/"), then(z3.Re("/"), second, rest))), "an address on this site"
            return
        elif prefix == "/" and i == 1:
            yield piece, Safe((), then(second, rest)), "an address on this site"
            return


def server(text: Text, **_):
    if not HOST_DECIDED.match(_prefix(text)):
        for var in text.vars:
            yield var, None, "one of the program's own addresses"


PLACES = {
    "CommandInjection": shell, "OSCommand": shell, "SQLInjection": sql, "SQLInjectionRisk": sql,
    "PathTraversal": path, "PathTraversalRisk": path, "EvalTainted": code, "EvalUsage": code, "ExecTainted": code,
    "ExecUsage": code, "XSS": markup, "XSSRisk": markup, "TemplateInjection": template,
    "TemplateInjectionRisk": template, "OpenRedirect": redirect, "SSRF": server, "SSRFRisk": server,
}


def argument(node, kind: str, sink: str):
    """The part of the dangerous call that must not be controlled, or None if that is not clear."""
    if not isinstance(node, ast.Call):
        if isinstance(node, ast.Return):  # an HTML response
            value = node.value
            return value.args[0] if isinstance(value, ast.Call) and value.args else value
        return node if isinstance(node, (ast.JoinedStr, ast.BinOp)) else None  # SQL text built here
    keywords = {k.arg: k.value for k in node.keywords}
    first = node.args[0] if node.args and not isinstance(node.args[0], ast.Starred) else None
    short = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
    if kind in ("CommandInjection", "OSCommand"):
        first = first if first is not None else keywords.get("args", keywords.get("cmd", keywords.get("command")))
        if isinstance(first, (ast.List, ast.Tuple)):  # ["sh", "-c", script]
            script = [b for a, b in zip(first.elts, first.elts[1:]) if isinstance(a, ast.Constant)
                      and a.value in ("-c", "-lc")]
            return script[0] if "-c script" in sink and script else None
        shell_on = keywords.get("shell")
        runs_shell = isinstance(shell_on, ast.Constant) and shell_on.value is True or short in (
            "system", "popen", "getoutput", "getstatusoutput", "create_subprocess_shell", "exec_command")
        return first if runs_shell else None
    if kind in ("SSRF", "SSRFRisk"):
        at = 1 if short in ("request", "stream") else 0
        return node.args[at] if len(node.args) > at else keywords.get("url")
    if kind in ("PathTraversal", "PathTraversalRisk") and sink.startswith("Path."):
        return node.func.value
    if kind in ("PathTraversal", "PathTraversalRisk") and short == "send_from_directory":
        return None
    names = {"OpenRedirect": ("url", "location"), "TemplateInjection": ("source",)}.get(kind, ())
    return first if first is not None else next((keywords[n] for n in names if n in keywords), None)
