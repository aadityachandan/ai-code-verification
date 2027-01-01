"""Apply a fix to the original text so that only the changed code changes.

The fix rules work on the syntax tree, and turning a tree back into text loses comments, blank lines and
quote style. minimal() takes the original text and the fixed text, finds the smallest nodes that differ and
replaces just those. The result is returned only if it parses to exactly the tree of the fixed text.
"""

from __future__ import annotations

import ast
from difflib import SequenceMatcher

BLOCKS = ("body", "orelse", "finalbody", "handlers", "cases")


def follow_line(before: str, after: str, line: int) -> int:
    """Where line number `line` of `before` is in `after`."""
    a, b = before.splitlines(), after.splitlines()
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if i1 < line <= i2:
            # In a changed region count from its end: added lines come before the code they protect
            return j1 + line - i1 if tag == "equal" else max(j1 + 1, j2 - (i2 - line))
    return line


class _CannotPatch(Exception):
    pass


def minimal(original: str, fixed: str) -> str:
    try:
        old, new = ast.parse(original), ast.parse(fixed)
        want = ast.dump(new)
    except (SyntaxError, ValueError):
        return fixed
    if ast.dump(old) == want:
        return original
    for inside_statements in (True, False):
        try:
            text = _Patch(original, inside_statements).apply(old, new)
            if ast.dump(ast.parse(text)) == want:
                return text
        except (_CannotPatch, SyntaxError, ValueError):
            pass
    return fixed


def _header(node) -> str:
    """The statement without its nested blocks."""
    return type(node).__name__ + "".join(
        ast.dump(v) if isinstance(v, ast.AST) else repr([ast.dump(x) if isinstance(x, ast.AST) else x for x in v])
        if isinstance(v, list) else repr(v) for k, v in ast.iter_fields(node) if k not in BLOCKS)


def _start(node) -> int:
    return min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", []))])


class _Patch:
    def __init__(self, source: str, inside_statements: bool):
        self.lines = source.encode("utf-8").splitlines(keepends=True)
        self.newline = b"\r\n" if self.lines and self.lines[0].endswith(b"\r\n") else b"\n"
        self.starts = [0]
        for line in self.lines:
            self.starts.append(self.starts[-1] + len(line))
        self.inside = inside_statements
        self.edits: list[tuple[int, int, bytes]] = []

    def apply(self, old: ast.Module, new: ast.Module) -> str:
        self._block(old.body, new.body)
        data = b"".join(self.lines)
        end = len(data) + 1
        for start, stop, text in sorted(self.edits, key=lambda e: (e[0], e[1]), reverse=True):
            if stop > end:
                raise _CannotPatch("overlapping edits")
            data, end = data[:start] + text + data[stop:], start
        return data.decode("utf-8")

    def _offset(self, line: int, column: int) -> int:
        return self.starts[line - 1] + column

    def _render(self, statements, column: int) -> bytes:
        pad = b" " * column
        text = ""
        for n, s in enumerate(statements):
            apart = n and not column and isinstance(s, (ast.FunctionDef, ast.ClassDef))  # two empty lines between functions
            text += ("\n\n\n" if apart else "\n" if n else "") + ast.unparse(s)
        text = text.encode("utf-8")
        return self.newline.join(pad + line if line else line for line in text.split(b"\n"))

    def _block(self, old: list, new: list):
        same = SequenceMatcher(None, [ast.dump(s) for s in old], [ast.dump(s) for s in new], autojunk=False)
        for tag, i1, i2, j1, j2 in same.get_opcodes():
            if tag == "equal":
                continue
            before, after = old[i1:i2], new[j1:j2]
            # Pair statements from the end: rules put the lines they add before the call they protect
            while before and after:
                self._statement(before.pop(), after.pop())
            if before:
                self._delete(before, old)
            if after:
                self._insert(after, old, i1)

    def _delete(self, gone: list, block: list):
        if len(gone) == len(block):
            raise _CannotPatch("the block would be empty")
        self.edits.append((self.starts[_start(gone[0]) - 1], self.starts[gone[-1].end_lineno], b""))

    def _insert(self, added: list, block: list, index: int):
        if not block:
            raise _CannotPatch("nothing to attach the new statements to")
        text = self._render(added, block[0].col_offset) + self.newline
        if block[0].col_offset == 0 and any(isinstance(s, (ast.FunctionDef, ast.ClassDef)) for s in added):
            text = self.newline * 2 * bool(index) + text + self.newline
        if index:
            at = self.starts[block[index - 1].end_lineno]
            if self.lines and at and not self.lines[block[index - 1].end_lineno - 1].endswith((b"\n", b"\r")):
                text = self.newline + text
        else:
            at = self.starts[_start(block[0]) - 1]
        self.edits.append((at, at, text))

    def _statement(self, old, new):
        if type(old) is type(new) and any(getattr(old, b, None) for b in BLOCKS) and _header(old) == _header(new) \
                and all(bool(getattr(old, b, None)) == bool(getattr(new, b, None)) for b in BLOCKS):
            for block in BLOCKS:
                if getattr(old, block, None):
                    self._block(getattr(old, block), getattr(new, block))
        elif self.inside:
            self._node(old, new)
        else:
            self._replace(old, new)

    def _node(self, old, new):
        """Descend to the smallest expressions that differ."""
        if ast.dump(old) == ast.dump(new):
            return
        fields = list(zip(ast.iter_fields(old), ast.iter_fields(new)))
        if type(old) is not type(new) or isinstance(old, (ast.JoinedStr, ast.Constant)):
            return self._replace(old, new)
        children, blocks = [], []
        for (name, a), (_, b) in fields:
            if name in BLOCKS and isinstance(a, list):
                if bool(a) != bool(b):
                    return self._replace(old, new)
                blocks.append((a, b))
            elif isinstance(a, ast.AST) and isinstance(b, ast.AST):
                children.append((a, b))
            elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b) \
                    and all(isinstance(x, ast.AST) for x in a + b):
                children += zip(a, b)
            elif a != b:
                return self._replace(old, new)
        for a, b in children:
            self._node(a, b)
        for a, b in blocks:
            self._block(a, b)

    def _replace(self, old, new):
        if not hasattr(old, "lineno") or isinstance(old, (ast.excepthandler, ast.arg)):
            raise _CannotPatch(type(old).__name__)
        if isinstance(old, ast.keyword) or isinstance(new, ast.keyword):
            text = (f"{new.arg}=" if new.arg else "**") + ast.unparse(new.value)
            start = self._offset(old.lineno, old.col_offset)
        elif isinstance(old, ast.stmt):
            text = self._render([new], old.col_offset).decode("utf-8").lstrip(" ")
            start = self._offset(_start(old), old.col_offset)
        else:
            text = ast.unparse(new)
            start = self._offset(old.lineno, old.col_offset)
        self.edits.append((start, self._offset(old.end_lineno, old.end_col_offset), text.encode("utf-8")))
