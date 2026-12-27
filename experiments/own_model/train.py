"""Fine-tune the base model with LoRA on a CPU, for a fixed time.

    python experiments/own_model/train.py --data pairs.jsonl [more.jsonl] --out adapter --minutes 120 [--start adapter]

LoRA trains small matrices beside the frozen weights: about 1% of the parameters.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from model import answer, load, messages  # noqa: E402

TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj", "up_proj", "down_proj", "gate_proj"]


def encode(tokenizer, row):
    prompt = tokenizer.apply_chat_template(messages(row["vulnerable"], row["finding"]), add_generation_prompt=True, tokenize=False)
    a = tokenizer(prompt, add_special_tokens=False)["input_ids"]
    b = tokenizer(answer(row["fixed"]) + "<|im_end|>\n", add_special_tokens=False)["input_ids"]
    return a + b, [-100] * len(a) + b  # the loss counts only the answer


def main() -> None:
    import torch
    from peft import LoraConfig, get_peft_model
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", nargs="+", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--minutes", type=float, default=120)
    ap.add_argument("--start", help="go on with this adapter")
    ap.add_argument("--rate", type=float, default=2e-4)
    ap.add_argument("--batch", type=int, default=4)
    ap.add_argument("--epochs", type=int, default=3)
    args = ap.parse_args()
    random.seed(0)
    torch.manual_seed(0)
    torch.set_num_threads(os.cpu_count() or 4)
    rows = []
    for path in args.data:
        with open(path, encoding="utf-8") as f:
            rows += [json.loads(line) for line in f]
    random.shuffle(rows)
    if args.start:
        tokenizer, model = load(args.start, trainable=True)
    else:
        tokenizer, model = load()
        model = get_peft_model(model, LoraConfig(r=16, lora_alpha=32, target_modules=TARGETS, task_type="CAUSAL_LM"))
    model.print_trainable_parameters()
    examples = [e for e in (encode(tokenizer, r) for r in rows) if len(e[0]) <= 900]
    held, examples = examples[:24], examples[24:]
    weights = [p for p in model.parameters() if p.requires_grad]
    optimizer = torch.optim.AdamW(weights, lr=args.rate, weight_decay=0.01)
    pad = tokenizer.pad_token_id

    def batch(items):
        size = max(len(ids) for ids, _ in items)
        return (torch.tensor([ids + [pad] * (size - len(ids)) for ids, _ in items]), torch.tensor([lb + [-100] * (size - len(lb)) for _, lb in items]),
                torch.tensor([[1] * len(ids) + [0] * (size - len(ids)) for ids, _ in items]))

    def loss_of(items):
        ids, labels, mask = batch(items)
        return model(input_ids=ids, attention_mask=mask, labels=labels).loss

    def check():
        model.eval()
        with torch.inference_mode():
            value = sum(loss_of(held[i:i + 4]).item() for i in range(0, len(held), 4)) / math.ceil(len(held) / 4)
        model.train()
        return value

    print(f"{len(examples)} examples, loss on {len(held)} others before: {check():.3f}", flush=True)
    start, limit, step, recent = time.time(), args.minutes * 60, 0, []
    total = args.epochs * len(examples) // args.batch
    for _ in range(args.epochs):
        # Similar lengths together: little padding, but in random order.
        order = sorted(range(len(examples)), key=lambda i: len(examples[i][0]) + random.random() * 60)
        batches = [order[i:i + args.batch] for i in range(0, len(order), args.batch)]
        random.shuffle(batches)
        for chosen in batches:
            used = time.time() - start
            if used > limit:
                break
            progress = max(used / limit, step / total)
            for group in optimizer.param_groups:  # warm up, then fall to a tenth
                group["lr"] = args.rate * min(1, (step + 1) / 20) * (0.1 + 0.9 * 0.5 * (1 + math.cos(math.pi * min(1, progress))))
            loss = loss_of([examples[i] for i in chosen])
            loss.backward()
            torch.nn.utils.clip_grad_norm_(weights, 1.0)
            optimizer.step()
            optimizer.zero_grad(set_to_none=True)
            step += 1
            recent.append(loss.item())
            if step % 20 == 0:
                print(f"step {step}/{total} loss {sum(recent[-20:]) / 20:.3f} {used / step:.1f}s per step", flush=True)
        if time.time() - start > limit:
            break
    print(f"{step} steps of {args.batch}, loss on the others after: {check():.3f}", flush=True)
    model.save_pretrained(args.out)
    with open(os.path.join(args.out, "training.json"), "w", encoding="utf-8") as f:
        json.dump({"steps": step, "batch": args.batch, "examples": len(examples), "minutes": round((time.time() - start) / 60), "loss": recent}, f)


if __name__ == "__main__":
    main()
