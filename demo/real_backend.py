"""Backend THAT cho demo (can GPU, vd Colab T4): Qwen2.5-Coder-1.5B + adapter QLoRA.

  BACKEND=real ADAPTER=/content/drive/MyDrive/sic-slm-sast/checkpoints/Dfast-seed0/adapter python -m demo.app --share

config "B" = mo hinh goc (tat adapter), "D" = co adapter. Diem s = P(REAL)/(P(REAL)+P(FALSE)) giong model/infer.py.
"""
from __future__ import annotations

import os
import time

from demo.scan import scan_code  # noqa: F401
from model.prompt import answer_token_ids, render_prompt

_M = {}


def _load():
    if _M:
        return _M
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    name = os.environ.get("MODEL", "Qwen/Qwen2.5-Coder-1.5B-Instruct")
    tok = AutoTokenizer.from_pretrained(name)
    try:
        model = AutoModelForCausalLM.from_pretrained(name, dtype=torch.float16, device_map="auto")
    except TypeError:
        model = AutoModelForCausalLM.from_pretrained(name, torch_dtype=torch.float16, device_map="auto")
    adapter = os.environ.get("ADAPTER")
    if adapter:
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, adapter)
    model.eval()
    _M.update(tok=tok, model=model, ids=answer_token_ids(tok), has_adapter=bool(adapter))
    return _M


def verify(alert: dict, config: str = "D") -> dict:
    import contextlib

    import torch
    m = _load()
    tok, model = m["tok"], m["model"]
    text, _, _ = render_prompt(tok, alert, config != "Bnp", 3072)
    enc = tok(text, return_tensors="pt", add_special_tokens=False).to(next(model.parameters()).device)
    ctx = model.disable_adapter() if (config in ("B", "Bnp") and m["has_adapter"]) else contextlib.nullcontext()
    t0 = time.perf_counter()
    with torch.inference_mode(), ctx:
        logits = model(**enc).logits[0, -1].float()
    lat = (time.perf_counter() - t0) * 1000
    rid, fid = m["ids"]
    s = float(torch.softmax(logits[[rid, fid]], dim=0)[0])
    src = "mo hinh that" + ("" if config in ("B", "Bnp") or m["has_adapter"] else " (CHUA nap adapter -> dang la B)")
    return {"pred": int(s >= 0.5), "score": round(s, 4), "verdict": "REAL" if s >= 0.5 else "FALSE",
            "latency_ms": round(lat, 1), "source": src}
