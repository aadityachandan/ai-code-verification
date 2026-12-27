"""SQL statements built by pasting values into text."""

from __future__ import annotations

import ast
import re

from aiverify.detectors.taint.knowledge import CLEAN, NOT_AN_ENTRY, QUERY_BUILDERS, SQL_SHAPE_RE, SQL_UPPER_RE, TAINTED
from aiverify.detectors.taint.syntax import walk


class SqlText:
    def _is_query_object(self, node) -> bool:
        """`sa.select(t).where(t.c.id == x)` or a variable that holds one, as opposed to SQL text."""
        if isinstance(node, ast.Name):
            return node.id in self._queries
        while isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                return func.id in QUERY_BUILDERS and self._from_imports.get(func.id, "").startswith("sqlalchemy")
            if not isinstance(func, ast.Attribute):
                return False
            if func.attr in QUERY_BUILDERS and not isinstance(func.value, ast.Constant) \
                    and (func.attr != "join" or self._is_query_object(func.value)):
                return True
            node = func.value
            if isinstance(node, ast.Name):
                return node.id in self._queries
        return False

    @staticmethod
    def _const_fragments(node) -> list[str]:
        """The literal pieces of an interpolated SQL string, longest-first, for matching the
        executed query back to where it was built."""
        parts = []
        for c in walk(node):
            if isinstance(c, ast.Constant) and isinstance(c.value, str):
                parts += [p.strip() for p in re.split(r"['\"]", c.value) if len(p.strip()) >= 4]
        return sorted(set(parts), key=len, reverse=True)

    @staticmethod
    def _const_text(node) -> str:
        parts = [c for c in walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
        parts.sort(key=lambda c: (c.lineno, c.col_offset))
        return "".join(c.value for c in parts)

    def _check_sql_build(self, node, value):
        """Remember SQL text interpolated with non-constant data (f-string, +, %, format)."""
        if value == CLEAN:
            return
        text = self._const_text(node)
        if len(text) < 12 or not SQL_SHAPE_RE.search(text):
            return
        if not (SQL_UPPER_RE.search(text) or re.match(r"\s*(select|insert|update|delete)\b",
                                                       text, re.IGNORECASE)):
            return
        prev = self._sql_builds.get(id(node))
        self._sql_builds[id(node)] = (node, max(value, prev[1] if prev else CLEAN))
        if value == TAINTED:
            self._sql_prov = getattr(self, "_sql_prov", {})
            self._sql_prov.setdefault(id(node), set()).update(self._expr_sources(node))

    def _track_sql_name(self, target, value_node):
        if isinstance(target, ast.Name):
            ids = [id(n) for n in walk(value_node) if id(n) in self._sql_builds]
            if ids:
                self._sql_names.setdefault(target.id, set()).update(ids)

    def _consume_sql(self, q):
        """SQL text that reaches a modelled sink is reported there, not at construction."""
        for n in walk(q):
            if id(n) in self._sql_builds:
                self._sql_consumed.add(id(n))
            if isinstance(n, ast.Name) and n.id in self._sql_names:
                self._sql_consumed |= self._sql_names[n.id]

    def _report_sql_builds(self):
        reported_lines = set()
        builds = sorted(self._sql_builds.items(),
                        key=lambda kv: (kv[1][0].lineno, -(getattr(kv[1][0], "end_col_offset", 0)
                                                         - kv[1][0].col_offset)))
        for key, (node, value) in builds:
            if key in self._sql_consumed or node.lineno in reported_lines:
                continue
            # an enclosing build on the same line is the same statement
            reported_lines.add(node.lineno)
            if value == TAINTED:
                sources = sorted(getattr(self, "_sql_prov", {}).get(key, set()))
                known = any(not NOT_AN_ENTRY.match(s) for s in sources)
                self._add_issue("SQLInjection", node,
                                "SQL statement built from attacker-controlled input "
                                "(use bound parameters)", "CRITICAL" if known else "HIGH", 2, taint="tainted",
                                sources=sources,
                                sink=f"SQL text (line {node.lineno})",
                                sql_fragments=self._const_fragments(node))
            else:
                self._add_issue("SQLInjectionRisk", node,
                                "SQL statement built by string interpolation from data of "
                                "unverified origin (use bound parameters)", "MEDIUM",
                                taint="unknown", sources=[], sink=f"SQL text (line {node.lineno})",
                                sql_fragments=self._const_fragments(node))
