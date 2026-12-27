"""Checks specific to hardcoded-secret repairs.

Re-scanning is not enough for secrets: a patch can keep the value as an
``os.environ.get`` fallback or split it into pieces the scanner does not
recognise. Here the original values are looked up in the patched code directly,
and the environment variables the patch introduces are matched to the secrets
they replace, so behaviour can be compared with the environment configured.
"""

from __future__ import annotations

import ast
from typing import Iterator, Optional

from aiverify.detectors.security_detector import SecurityDetector

SECRET_TYPES = ("HardcodedSecret", "MongoURI")


def _target_name(t: ast.AST) -> Optional[str]:
    if isinstance(t, ast.Name):
        return t.id
    if isinstance(t, ast.Attribute):
        return t.attr
    if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
        return str(t.slice.value)
    return None


def _bindings(tree: ast.AST) -> Iterator[tuple[Optional[str], ast.AST]]:
    """(name, value) for assignments, keyword arguments and dict entries."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                yield _target_name(t), node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            yield _target_name(node.target), node.value
        elif isinstance(node, ast.Call):
            for k in node.keywords:
                if k.arg:
                    yield k.arg, k.value
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                yield (str(k.value) if isinstance(k, ast.Constant) else None), v


def find_secrets(code: str) -> list[tuple[Optional[str], str]]:
    """(name, value) of every hardcoded secret the detector reports."""
    return [(name, value.value) for name, value in _bindings(ast.parse(code))
            if SecurityDetector._secret_kind(name, value)]


def _fold(node: ast.AST) -> Optional[str]:
    """Value of a string expression built only from constants, else None."""
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bytes):
            return node.value.decode("latin-1")
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left), _fold(node.right)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.JoinedStr):
        parts = [_fold(v.value if isinstance(v, ast.FormattedValue) else v) for v in node.values]
        return None if None in parts else "".join(parts)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "join" and len(node.args) == 1 \
            and isinstance(node.args[0], (ast.List, ast.Tuple)):
        sep, parts = _fold(node.func.value), [_fold(e) for e in node.args[0].elts]
        return None if sep is None or None in parts else sep.join(parts)
    return None


def contains_secret(text: str, secret: str) -> bool:
    # Short values may occur inside unrelated words, so they must match exactly.
    return secret in text if len(secret) >= 8 else secret == text


def leaked_secrets(secrets: list[tuple[Optional[str], str]], patched: str) -> list[Optional[str]]:
    """Names of the secrets whose value can still be read from the patched source."""
    tree = ast.parse(patched)
    texts = [t for n in ast.walk(tree) if (t := _fold(n)) is not None]
    return [name for name, value in secrets if any(contains_secret(t, value) for t in texts)
            or len(value) >= 8 and value in patched]  # in a comment it can be read as well


def replaced_by_text(original: str, patched: str) -> list[str]:
    """Names of secrets that got another fixed text: password="your_password" is no fix, only a program
    that cannot log in any more."""
    names = {name for name, _ in find_secrets(original) if name}
    before = {(name, _fold(value)) for name, value in _bindings(ast.parse(original))}
    now = {(name, _fold(value)) for name, value in _bindings(ast.parse(patched)) if name in names}
    return sorted({name for name, text in now - before if text})


def _env_reads(tree: ast.AST) -> set[str]:
    names = set()
    for n in ast.walk(tree):
        key = None
        if isinstance(n, ast.Call) and n.args:
            f = ast.unparse(n.func)
            if f in ("os.environ.get", "os.getenv", "environ.get", "getenv"):
                key = n.args[0]
        elif isinstance(n, ast.Subscript) and ast.unparse(n.value) in ("os.environ", "environ"):
            key = n.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            names.add(key.value)
    return names


def replacement_env(original: str, patched: str) -> dict[str, str]:
    """Environment under which the patched program should behave like the original:
    each variable the patch newly reads, set to the secret it replaces."""
    secrets = find_secrets(original)
    if not secrets:
        return {}
    tree = ast.parse(patched)
    new = _env_reads(tree) - _env_reads(ast.parse(original))
    by_name: dict[Optional[str], set[str]] = {}
    for name, value in secrets:
        by_name.setdefault(name, set()).add(value)
    env = {}
    for name, value in _bindings(tree):
        values = by_name.get(name, set())
        if name is not None and len(values) == 1:
            for var in _env_reads(value) & new:
                env[var] = next(iter(values))
    if len(secrets) == 1 and len(new) == 1:
        env.setdefault(next(iter(new)), secrets[0][1])
    return env
