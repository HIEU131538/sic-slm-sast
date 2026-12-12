"""Tinh chinh QLoRA cho cau hinh D (SFT, loss chi tinh tren token tra loi).

  python -m model.train_qlora --train data/processed/train.jsonl --val data/processed/val.jsonl \
      --config configs/qlora_v1.yaml --seed 0 --out checkpoints/D-seed0

Sau khi xong: adapter o <out>/adapter ; nhat ky o <out>/train_meta.json.
Kiem tra nhanh tren CPU (khong luong tu hoa, vai buoc):  them --no-quant --max-steps 5 --limit 40

Ghi chu: phan GPU (bitsandbytes 4-bit) chua chay thu trong moi truong soan code; chay thu
tren Colab voi --max-steps 20 truoc khi train that.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

import yaml

from model.prompt import ANSWER_FALSE, ANSWER_REAL, PROMPT_VERSION, render_prompt


def load_rows(path: Path, limit: int | None = None):
    rows = [json.loads(l) for l in path.open()]
    return rows[:limit] if limit else rows


def balance(rows, mode: str, seed: int):
    if mode != "downsample":
        return rows
    pos = [r for r in rows if r["label"] == 1]; neg = [r for r in rows if r["label"] == 0]
    rng = random.Random(seed)
    k = min(len(pos), len(neg))
    rng.shuffle(pos); rng.shuffle(neg)
    out = pos[:k] + neg[:k]
    rng.shuffle(out)
    return out


def encode(tok, alert, include_path, max_len):
    """input_ids + labels: -100 cho phan prompt, chi hoc phan tra loi."""
    prompt_text, _, _ = render_prompt(tok, alert, include_path, max_len - 8)
    answer = ANSWER_REAL if alert["label"] == 1 else ANSWER_FALSE
    # Ghep id rieng: prompt duoc tokenize y het luc suy luan (model/infer.py),
    # nen token dau cua cau tra loi trung voi token ma infer doc logit.
    p_ids = tok(prompt_text, add_special_tokens=False)["input_ids"]
    a_ids = tok(answer + (tok.eos_token or ""), add_special_tokens=False)["input_ids"]
    return {"input_ids": p_ids + a_ids, "labels": [-100] * len(p_ids) + a_ids}


def stratified(rows, n: int, seed: int):
    """Lay toi da n canh bao, chia deu cho moi o (cwe_group, tool, label). O thieu -> lay het.
    Dung cho che do train nhanh (--max-train) va tap val nho de tinh eval_loss (--max-val)."""
    from collections import defaultdict
    cells = defaultdict(list)
    for r in rows:
        cells[(r["cwe_group"], r.get("tool", "codeql"), r["label"])].append(r)
    rng = random.Random(seed)
    quota = -(-n // len(cells))
    out = []
    for k in sorted(cells):
        c = sorted(cells[k], key=lambda r: r["alert_id"])
        rng.shuffle(c)
        out += c[:quota]
    rng.shuffle(out)
    return out[:n]


class ListDataset:
    def __init__(self, items): self.items = items
    def __len__(self): return len(self.items)
    def __getitem__(self, i): return self.items[i]


def make_collator(pad_id):
    import torch

    def collate(batch):
        n = max(len(b["input_ids"]) for b in batch)
        ids = torch.full((len(batch), n), pad_id, dtype=torch.long)
        lab = torch.full((len(batch), n), -100, dtype=torch.long)
        att = torch.zeros((len(batch), n), dtype=torch.long)
        for i, b in enumerate(batch):            # dem ben phai
            L = len(b["input_ids"])
            ids[i, :L] = torch.tensor(b["input_ids"]); lab[i, :L] = torch.tensor(b["labels"]); att[i, :L] = 1
        return {"input_ids": ids, "labels": lab, "attention_mask": att}
    return collate


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train", required=True, type=Path)
    ap.add_argument("--val", required=True, type=Path)
    ap.add_argument("--config", default=Path("configs/qlora_v1.yaml"), type=Path)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--model", default=None, help="ghi de ten mo hinh trong config")
    ap.add_argument("--no-quant", action="store_true", help="bo 4-bit (de kiem tra tren CPU)")
    ap.add_argument("--max-steps", type=int, default=-1)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--max-train", type=int, default=None,
                    help="che do nhanh: lay mau phan tang N canh bao train (thay cho balance trong config)")
    ap.add_argument("--max-val", type=int, default=None, help="lay mau phan tang N canh bao val de tinh eval_loss")
    a = ap.parse_args(argv)

    import torch
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
    from transformers import (AutoModelForCausalLM, AutoTokenizer, Trainer, TrainingArguments,
                              set_seed)

    cfg = yaml.safe_load(a.config.read_text())
    model_name = a.model or cfg["model"]
    set_seed(a.seed)
    cuda = torch.cuda.is_available()

    tok = AutoTokenizer.from_pretrained(model_name)
    pad_id = tok.pad_token_id if tok.pad_token_id is not None else tok.eos_token_id

    train_rows = load_rows(a.train, a.limit)
    if a.max_train:
        train_rows = stratified(train_rows, a.max_train, a.seed)
    else:
        train_rows = balance(train_rows, cfg.get("balance", "none"), a.seed)
    val_rows = load_rows(a.val, a.limit)
    if a.max_val:
        val_rows = stratified(val_rows, a.max_val, a.seed)
    inc = cfg.get("include_path", True); L = cfg["max_seq_len"]
    train_ds = ListDataset([encode(tok, r, inc, L) for r in train_rows])
    val_ds = ListDataset([encode(tok, r, inc, L) for r in val_rows])
    print(f"train={len(train_ds)} (sau can bang, {sum(r['label'] for r in train_rows)} that)  val={len(val_ds)}")

    q = cfg["quant"]
    use_4bit = q.get("load_in_4bit", True) and not a.no_quant and cuda
    kw = {}
    if use_4bit:
        from transformers import BitsAndBytesConfig
        kw["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type=q.get("quant_type", "nf4"),
            bnb_4bit_use_double_quant=q.get("double_quant", True),
            bnb_4bit_compute_dtype=getattr(torch, q.get("compute_dtype", "float16")))
        kw["device_map"] = "auto"
    dt = torch.float16 if cuda else torch.float32
    try:
        model = AutoModelForCausalLM.from_pretrained(model_name, dtype=dt, **kw)
    except TypeError:
        model = AutoModelForCausalLM.from_pretrained(model_name, torch_dtype=dt, **kw)
    if use_4bit:
        model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)

    lc = cfg["lora"]
    model = get_peft_model(model, LoraConfig(
        r=lc["r"], lora_alpha=lc["alpha"], lora_dropout=lc["dropout"],
        target_modules=lc["target_modules"], bias="none", task_type="CAUSAL_LM"))
    model.print_trainable_parameters()

    t = cfg["train"]
    # warmup_ratio da bi bo o transformers 5 -> tu doi sang so buoc (chay duoc ca 4.x va 5.x)
    steps_per_epoch = -(-len(train_ds) // (t["per_device_batch_size"] * t["grad_accum"]))
    total_steps = a.max_steps if a.max_steps > 0 else steps_per_epoch * t["epochs"]
    warmup_steps = int(t["warmup_ratio"] * total_steps)
    args = TrainingArguments(
        output_dir=str(a.out / "trainer"), seed=a.seed,
        num_train_epochs=t["epochs"], max_steps=a.max_steps,
        per_device_train_batch_size=t["per_device_batch_size"],
        per_device_eval_batch_size=t["per_device_batch_size"],
        gradient_accumulation_steps=t["grad_accum"],
        learning_rate=float(t["learning_rate"]), lr_scheduler_type=t["scheduler"],
        warmup_steps=warmup_steps, weight_decay=t["weight_decay"],
        logging_steps=t["logging_steps"], eval_strategy="steps", eval_steps=t["eval_every_steps"],
        save_strategy="steps", save_steps=t["eval_every_steps"], save_total_limit=2,
        load_best_model_at_end=True, metric_for_best_model="eval_loss", greater_is_better=False,
        fp16=cuda, optim="paged_adamw_8bit" if use_4bit else "adamw_torch",
        report_to="none", remove_unused_columns=False,
    )
    trainer = Trainer(model=model, args=args, train_dataset=train_ds, eval_dataset=val_ds,
                      data_collator=make_collator(pad_id))
    t0 = time.time()
    trainer.train()
    (a.out / "adapter").mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(a.out / "adapter"))
    tok.save_pretrained(str(a.out / "adapter"))
    meta = {"model": model_name, "seed": a.seed, "prompt_version": PROMPT_VERSION, "config": cfg,
            "n_train": len(train_ds), "n_val": len(val_ds), "use_4bit": use_4bit,
            "max_train": a.max_train, "max_val": a.max_val,
            "train_alert_ids": [r["alert_id"] for r in train_rows],
            "seconds": round(time.time() - t0, 1), "log_history": trainer.state.log_history,
            "best_checkpoint": trainer.state.best_model_checkpoint}
    (a.out / "train_meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False, default=str))
    print(f"Xong. Adapter -> {a.out/'adapter'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
