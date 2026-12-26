"""Small helpers for reading syntax trees."""

from __future__ import annotations

import ast
from typing import Optional

from aiverify.detectors.taint.knowledge import NEVER_RETURN


def walk(node) -> tuple:
    """ast.walk(), remembered on the node: the same expressions are visited many times."""
    try:
        return node._all_nodes
    except AttributeError:
        node._all_nodes = tuple(ast.walk(node))
        return node._all_nodes


def dotted(node) -> Optional[str]:
    """`a.b.c` -> "a.b.c"; anything else -> None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def terminates(body) -> bool:
    """Does this block always leave the enclosing code path?"""
    if not body:
        return False
    last = body[-1]
    if isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break)):
        return True
    if isinstance(last, ast.If) and last.orelse:
        return terminates(last.body) and terminates(last.orelse)
    return isinstance(last, ast.Expr) and isinstance(last.value, ast.Call) \
        and (dotted(last.value.func) or "").split(".")[-1] in NEVER_RETURN


def decorator_name(d) -> str:
    node = d.func if isinstance(d, ast.Call) else d
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def annotation_name(node) -> str:
    """`int` -> "int", `Optional[int]` / `int | None` -> "int", `uuid.UUID` -> "UUID"."""
    if isinstance(node, ast.Subscript) and annotation_name(node.value) == "Optional":
        return annotation_name(node.slice)
    if isinstance(node, ast.BinOp) and isinstance(node.right, ast.Constant) and node.right.value is None:
        return annotation_name(node.left)
    return (dotted(node) or "").split(".")[-1] if node is not None else ""
