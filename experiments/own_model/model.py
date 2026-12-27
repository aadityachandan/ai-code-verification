"""The base model, how a finding is put to it, and how its answer is read."""

from __future__ import annotations

import ast
import re

BASE = "Qwen/Qwen2.5-Coder-0.5B-Instruct"  # Apache 2.0, half a billion parameters
REVISION = "main"
SYSTEM = "You fix security vulnerabilities in Python programs. Keep everything else as it is. Answer with the complete fixed program."


def messages(code: str, finding: str) -> list[dict]:
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": f"Vulnerability: {finding}\n\n```python\n{code.strip()}\n```"}]


def answer(code: str) -> str:
    return f"```python\n{code.strip()}\n```"


def read(text: str) -> str | None:
    """The program in an answer, or None when there is no valid one."""
    match = re.search(r"```(?:python)?\s*\n(.*?)(?:\n```|\Z)", text, re.S)
    code = (match.group(1) if match else text).strip() + "\n"
    try:
        ast.parse(code)
    except (SyntaxError, ValueError):
        return None
    return code


def load(adapter: str | None = None, trainable: bool = False):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    tokenizer = AutoTokenizer.from_pretrained(BASE, revision=REVISION)
    model = AutoModelForCausalLM.from_pretrained(BASE, revision=REVISION, dtype=torch.float32)
    if adapter:
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, adapter, is_trainable=trainable)
        if not trainable:
            model = model.merge_and_unload()
    return tokenizer, model


def write(tokenizer, model, code: str, finding: str, samples: int = 0, temperature: float = 0.7, limit: int = 700) -> list[str]:
    """One greedy answer, then `samples` varied ones."""
    import torch
    prompt = tokenizer.apply_chat_template(messages(code, finding), add_generation_prompt=True, return_tensors="pt", return_dict=True)
    size = prompt["input_ids"].shape[1]
    room = min(limit, int(len(tokenizer(code)["input_ids"]) * 1.6) + 220)
    out = []
    with torch.inference_mode():
        for how in [{"do_sample": False}] + ([{"do_sample": True, "temperature": temperature, "top_p": 0.95, "num_return_sequences": samples}] if samples else []):
            ids = model.generate(**prompt, max_new_tokens=room, pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id, **how)
            out += tokenizer.batch_decode(ids[:, size:], skip_special_tokens=True)
    return out
