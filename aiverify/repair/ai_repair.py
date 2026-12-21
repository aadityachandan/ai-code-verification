"""LLM-backed patch generator.

The model is asked for a *structured* JSON patch (full fixed source + explanation
+ self-reported confidence) instead of free text, so the result can be fed
straight into the verifier. Verification feedback from a failed attempt can be
passed back in, which is what makes the repair loop agentic.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Optional, Protocol

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()

DEFAULT_MODEL = "gemini-2.5-flash"


class PatchSchema(BaseModel):
    """JSON schema the model must answer with."""

    fixed_code: str = Field(description="The complete fixed Python source file.")
    explanation: str = Field(description="Short explanation of what was changed and why.")
    confidence: int = Field(description="0-100: how confident you are the fix is correct.")
    addressed_issues: list[str] = Field(
        default_factory=list, description="Issue types this patch addresses."
    )


@dataclass
class Patch:
    code: str
    explanation: str
    confidence: int = 50
    addressed_issues: list[str] = field(default_factory=list)
    source: str = "ai"


class LLMBackend(Protocol):
    """Anything that turns a prompt into a PatchSchema-shaped dict (or raw JSON text)."""

    def complete(self, prompt: str) -> "dict | str": ...


def _get_api_key() -> Optional[str]:
    key = os.getenv("GEMINI_API_KEY")
    if key:
        return key
    try:  # only available when running under Streamlit with secrets configured
        import streamlit as st

        return st.secrets.get("GEMINI_API_KEY")
    except Exception:
        return None


class GeminiBackend:
    """google-genai backend using native structured (JSON schema) output."""

    def __init__(self, api_key: str, model: Optional[str] = None):
        from google import genai

        self.client = genai.Client(api_key=api_key)
        self.model = model or os.getenv("GEMINI_MODEL", DEFAULT_MODEL)

    def complete(self, prompt: str):
        from google.genai import types

        response = self.client.models.generate_content(
            model=self.model,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=PatchSchema,
                temperature=0.2,
            ),
        )
        if getattr(response, "parsed", None) is not None:
            return response.parsed.model_dump()
        return response.text

    def text(self, prompt: str) -> str:
        """Plain-text completion (used for grounded explanations)."""
        from google.genai import types

        response = self.client.models.generate_content(
            model=self.model, contents=prompt,
            config=types.GenerateContentConfig(temperature=0.1),
        )
        return response.text or ""


def gemini_text_llm() -> Optional[callable]:
    """A prompt -> text callable backed by Gemini, or None if no key/SDK is configured."""
    key = _get_api_key()
    if not key:
        return None
    try:
        return GeminiBackend(key).text
    except Exception:
        return None


SYSTEM_PROMPT = """You are a secure Python code repair assistant.

Fix ALL of the listed issues in the code below. Rules:
- Return the COMPLETE fixed file, not a fragment or a diff.
- Keep every existing top-level function name and signature unchanged.
- Preserve behaviour for benign/valid inputs; only change what is needed to
  remove the bug or vulnerability (e.g. validate input, use safe APIs such as
  ast.literal_eval, subprocess.run with an argument list, parameterised SQL).
- Do not introduce new security issues, eval/exec, or os.system.
Answer only with JSON matching the requested schema."""


def _format_issues(issues: list[dict]) -> str:
    lines = []
    for i in issues:
        lines.append(f"- [{i.get('type')}] line {i.get('line', '?')}: {i.get('message', '')}")
    return "\n".join(lines) or "- (none)"


def build_prompt(code: str, issues: list[dict], feedback: Optional[str] = None) -> str:
    prompt = f"""{SYSTEM_PROMPT}

### Code
```python
{code}
```

### Issues found by static analysis
{_format_issues(issues)}
"""
    if feedback:
        prompt += f"""
### Your previous attempt was REJECTED by the verifier
{feedback}

Produce a new patch that fixes these problems.
"""
    return prompt


_FENCE_RE = re.compile(r"^```(?:json|python)?\s*|\s*```$", re.MULTILINE)


def parse_patch(raw) -> Optional[Patch]:
    """Accept a dict or JSON text (optionally fenced) and validate it."""
    try:
        if isinstance(raw, str):
            raw = json.loads(_FENCE_RE.sub("", raw.strip()))
        data = PatchSchema.model_validate(raw)
    except Exception:
        return None
    code = _FENCE_RE.sub("", data.fixed_code.strip()) + "\n"
    return Patch(
        code=code,
        explanation=data.explanation,
        confidence=max(0, min(100, data.confidence)),
        addressed_issues=list(data.addressed_issues),
    )


# Errors where another attempt cannot succeed (auth / configuration problems).
_FATAL_MARKERS = ("API_KEY_INVALID", "API key not valid", "PERMISSION_DENIED",
                  "UNAUTHENTICATED", "NOT_FOUND", "is not found for API version")


class AIRepair:
    """Thin wrapper that builds prompts, calls a backend and parses the patch."""

    def __init__(self, backend: Optional[LLMBackend] = None):
        self.error: Optional[str] = None
        self.fatal = False  # True when retrying is pointless (bad key, unknown model...)
        if backend is not None:
            self.backend = backend
            return
        key = _get_api_key()
        if not key:
            self.backend = None
            self.error = "GEMINI_API_KEY not set"
            return
        try:
            self.backend = GeminiBackend(key)
        except Exception as e:  # pragma: no cover - depends on environment
            self.backend = None
            self.error = f"Could not create Gemini client: {e}"

    @property
    def available(self) -> bool:
        return self.backend is not None

    def generate_patch(
        self, code: str, issues: list[dict], feedback: Optional[str] = None
    ) -> Optional[Patch]:
        if not self.available:
            return None
        try:
            raw = self.backend.complete(build_prompt(code, issues, feedback))
        except Exception as e:
            msg = str(e)
            self.fatal = any(m in msg for m in _FATAL_MARKERS)
            self.error = "AI request failed: " + (msg[:200] + "..." if len(msg) > 200 else msg)
            return None
        patch = parse_patch(raw)
        if patch is None:
            self.error = "AI returned a response that did not match the patch schema"
        return patch

    # Backwards-compatible helper used by older callers: free-text suggestion.
    def generate_fix(self, code, issue):
        patch = self.generate_patch(code, [issue])
        if patch is None:
            return f"AI suggestion unavailable: {self.error}"
        return f"{patch.explanation}\n\n```python\n{patch.code}```"
