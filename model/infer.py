"""Chay SLM tren cac canh bao va ghi du doan (cau hinh B, Bnp, D).

Diem s = P(REAL) / (P(REAL) + P(FALSE)) doc tu logit o vi tri dau ra dau tien.

Vi du (chay tu thu muc goc repo):
  # B, zero-shot tren pilot
  python -m model.infer --alerts data/pilot/alerts_pilot.jsonl --config B --run-id B-pilot-v1
  # B tren tap val + test that
  python -m model.infer --alerts data/processed/val.jsonl data/processed/test.jsonl --config B --run-id B-seed0
  # D: them adapter QLoRA
  python -m model.infer --alerts data/processed/val.jsonl data/processed/test.jsonl --config D \
      --adapter checkpoints/D-seed0/adapter --seed 0 --run-id D-seed0

Ghi ra runs/<run_id>.jsonl (schema/prediction.schema.json) va runs/<run_id>.meta.json.
"""
from __future__ import annotations

import argparse
import json
import platform
import random
import re
import sys
import time
from pathlib import Path

from model.prompt import PROMPT_VERSION, answer_token_ids, render_prompt

DEFAULT_MODEL = "Qwen/Qwen2.5-Coder-1.5B-Instruct"


def load_model(name: str, dtype: str, adapter: str | None):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tdtype = {"fp16": torch.float16, "bf16": torch.bfloat16, "fp32": torch.float32}[dtype]
    if not torch.cuda.is_available() and tdtype != torch.float32:
        print("[canh bao] Khong co GPU -> chuyen sang fp32 tren CPU (cham).")
        tdtype = torch.float32
    tok = AutoTokenizer.from_pretrained(name)
    kw = {"device_map": "auto"} if torch.cuda.is_available() else {}
    try:
        model = AutoModelForCausalLM.from_pretrained(name, dtype=tdtype, **kw)
    except TypeError:                                   # transformers cu dung torch_dtype
        model = AutoModelForCausalLM.from_pretrained(name, torch_dtype=tdtype, **kw)
    if adapter:
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, adapter)
        model = model.merge_and_unload()               # B va D cung do chinh xac so
    model.eval()
    return tok, model


def read_alerts(paths: list[Path], split: str | None, limit: int | None, tool: str | None = None):
    rows = []
    for p in paths:
        for line in p.open():
            r = json.loads(line)
            if split and r.get("split") != split:
                continue
            if tool and r.get("tool", "codeql") != tool:
                continue
            rows.append(r)
    return rows[:limit] if limit else rows


def strip_static(code: str) -> str:
    """Bo tu khoa 'static' o dau chu ky ham (chi lan dau tien, giu nguyen phan con lai)."""
    return re.sub(r"^(\s*)static\s+", r"\1", code, count=1)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--alerts", nargs="+", required=True, type=Path)
    ap.add_argument("--config", required=True, choices=["B", "Bnp", "D"])
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--adapter", default=None, help="thu muc adapter LoRA (bat buoc voi D)")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--split", default=None, help="chi chay canh bao co split nay (train/val/test/real)")
    ap.add_argument("--max-input-tokens", type=int, default=3072)
    ap.add_argument("--dtype", default="fp16", choices=["fp16", "bf16", "fp32"])
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--tool", default=None, choices=["codeql", "flawfinder"],
                    help="chi chay canh bao cua 1 cong cu (vd Bnp chi co y nghia voi codeql)")
    ap.add_argument("--resume", action="store_true",
                    help="file runs/<run_id>.jsonl da co -> bo qua alert da chay, ghi tiep (khi Colab bi ngat)")
    ap.add_argument("--out-dir", type=Path, default=Path("runs"))
    ap.add_argument("--strip-static", action="store_true",
                    help="thi nghiem kiem chung: xoa tu khoa 'static' dau ham truoc khi dung prompt "
                         "(trong Juliet ham good* thuong la static -> kiem tra mo hinh co dua vao dau hieu nay)")
    a = ap.parse_args(argv)
    if a.config == "D" and not a.adapter:
        ap.error("Cau hinh D can --adapter")

    import torch
    random.seed(a.seed); torch.manual_seed(a.seed)

    alerts = read_alerts(a.alerts, a.split, a.limit, a.tool)
    cfg_out = a.config + ("-nostatic" if a.strip_static else "")
    if a.strip_static:
        for al in alerts:
            al["function_code"] = strip_static(al["function_code"])
    a.out_dir.mkdir(parents=True, exist_ok=True)
    out_path = a.out_dir / f"{a.run_id}.jsonl"
    done = set()
    if a.resume and out_path.exists():
        for line in out_path.open():
            try:
                done.add(json.loads(line)["alert_id"])
            except (json.JSONDecodeError, KeyError):
                pass                                     # dong cuoi bi cat do ngat giua chung
        alerts = [al for al in alerts if al["alert_id"] not in done]
        print(f"--resume: da co {len(done)} du doan, con {len(alerts)}")
    elif out_path.exists():
        print(f"[canh bao] {out_path} da ton tai -> ghi de (dung --resume de chay tiep)")
    print(f"{len(alerts)} canh bao, cau hinh {a.config}, prompt {PROMPT_VERSION}")
    tok, model = load_model(a.model, a.dtype, a.adapter)
    rid, fid = answer_token_ids(tok)
    device = next(model.parameters()).device
    include_path = a.config != "Bnp"

    n_trunc = n_fail = 0
    lengths = []
    if torch.cuda.is_available():
        torch.cuda.reset_peak_memory_stats()
    t_start = time.time()
    if done:                                             # bo dong cuoi hong (neu co) truoc khi ghi tiep
        good = [l for l in out_path.open() if l.strip().endswith("}")]
        out_path.write_text("".join(good))
    with out_path.open("a" if done else "w") as fout, torch.inference_mode():
        for i, al in enumerate(alerts, 1):
            rec = {"schema_version": "1.0", "alert_id": al["alert_id"], "config": cfg_out,
                   "run_id": a.run_id, "seed": a.seed, "split": al.get("split", "val")}
            try:
                text, n_tok, cut = render_prompt(tok, al, include_path, a.max_input_tokens)
                n_trunc += cut; lengths.append(n_tok)
                enc = tok(text, return_tensors="pt", add_special_tokens=False).to(device)
                if torch.cuda.is_available():
                    torch.cuda.synchronize()
                t0 = time.perf_counter()
                logits = model(**enc).logits[0, -1].float()
                if torch.cuda.is_available():
                    torch.cuda.synchronize()
                lat = (time.perf_counter() - t0) * 1000
                two = torch.softmax(logits[[rid, fid]], dim=0)
                s = float(two[0])
                top = tok.decode([int(torch.argmax(logits))])
                rec.update(pred=int(s >= 0.5), score=round(s, 6), parse_ok=True,
                           latency_ms=round(lat, 2), raw_output=top)
            except Exception as e:                       # loi xu ly -> GIU canh bao
                n_fail += 1
                rec.update(pred=1, score=None, parse_ok=False, latency_ms=None,
                           raw_output=f"ERROR: {type(e).__name__}: {str(e)[:150]}")
            rec["vram_peak_gb"] = (round(torch.cuda.max_memory_allocated() / 1e9, 2)
                                   if torch.cuda.is_available() else None)
            fout.write(json.dumps(rec, ensure_ascii=False) + "\n")
            if i % 200 == 0:
                fout.flush()
            if i % 50 == 0 or i == len(alerts):
                print(f"  {i}/{len(alerts)}  ({time.time()-t_start:.0f}s)", flush=True)

    meta = {
        "run_id": a.run_id, "config": cfg_out, "model": a.model, "adapter": a.adapter,
        "strip_static": a.strip_static,
        "prompt_version": PROMPT_VERSION, "include_path": include_path, "dtype": a.dtype,
        "seed": a.seed, "max_input_tokens": a.max_input_tokens, "alerts_files": [str(p) for p in a.alerts],
        "split_filter": a.split, "tool_filter": a.tool, "resumed_from": len(done), "n": len(alerts), "n_truncated": n_trunc, "n_failed": n_fail,
        "answer_token_ids": [rid, fid],
        "prompt_tokens": {"max": max(lengths, default=0),
                          "p95": sorted(lengths)[int(0.95 * (len(lengths) - 1))] if lengths else 0},
        "gpu": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
        "python": platform.python_version(), "torch": torch.__version__,
        "transformers": __import__("transformers").__version__,
        "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t_start)),
        "seconds": round(time.time() - t_start, 1),
    }
    (a.out_dir / f"{a.run_id}.meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False))
    print(f"Xong -> {out_path}  (cat ngan: {n_trunc}, loi: {n_fail})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
