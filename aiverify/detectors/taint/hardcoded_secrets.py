"""Passwords, tokens and keys written in the source."""

from __future__ import annotations

import ast
import re
from typing import Optional

from aiverify.detectors.taint.knowledge import (
    ABOUT_A_SECRET, FILLED_IN_LATER, LABEL_VALUE_RE, MONGO_URI_RE, NOT_SECRET_VALUES, SECRET_NAME_RE, SECRET_VALUE_RES,
)


class HardcodedSecrets:
    @staticmethod
    def _secret_kind(name: Optional[str], value) -> Optional[str]:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return None
        text = value.value.strip()
        if MONGO_URI_RE.search(text):
            return "MongoURI"
        if any(r.search(text) for r in SECRET_VALUE_RES):
            return "HardcodedSecret"
        if name and SECRET_NAME_RE.search(name):
            low = text.lower()
            if low in NOT_SECRET_VALUES or " " in text or low == name.lower():
                return None
            if len(text) < 4 or re.fullmatch(r"[a-z_]+", text) and low in name.lower():
                return None
            if name.upper().endswith(ABOUT_A_SECRET) or FILLED_IN_LATER.fullmatch(text):
                return None
            # Label-like values ("HIGH", "CWE-798", "hardcoded_secret") are enum/config
            # constants, not credentials.
            if LABEL_VALUE_RE.fullmatch(text):
                return None
            return "HardcodedSecret"
        return None

    def _report_secret(self, kind, node):
        if kind == "MongoURI":
            self._add_issue(kind, node, "Hardcoded MongoDB URI with credentials", "HIGH")
        elif kind:
            self._add_issue(kind, node, "Possible hardcoded secret", "HIGH")

    def _check_secret_assign(self, targets, value):
        for t in targets:
            name = t.id if isinstance(t, ast.Name) else getattr(t, "attr", None)
            if isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant):
                name = str(t.slice.value)
            self._report_secret(self._secret_kind(name, value), value)

    def _check_secret_kwargs(self, node: ast.Call):
        for k in node.keywords:
            if k.arg:
                self._report_secret(self._secret_kind(k.arg, k.value), k.value)

    def _check_secret_dict(self, node: ast.Dict):
        for k, v in zip(node.keys, node.values):
            key = k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None
            self._report_secret(self._secret_kind(key, v), v)
