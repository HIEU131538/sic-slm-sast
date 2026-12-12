"""Backend THAT cho demo: Qwen2.5-Coder-1.5B + adapter QLoRA. GPU (Colab T4) hoac CPU (laptop, cham hon).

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
    # co GPU: FP16 tren GPU; khong co GPU (laptop): FP32 tren CPU (~6 GB RAM, vai giay/canh bao)
    cuda = torch.cuda.is_available()
    dt = torch.float16 if cuda else torch.float32
    kw = {"device_map": "auto"} if cuda else {}
    try:
        model = AutoModelForCausalLM.from_pretrained(name, dtype=dt, **kw)
    except TypeError:
        model = AutoModelForCausalLM.from_pretrained(name, torch_dtype=dt, **kw)
    print(f"[demo] mo hinh tren {'GPU' if cuda else 'CPU'} ({dt}), adapter: {os.environ.get('ADAPTER') or 'khong'}")
    adapter = os.environ.get("ADAPTER")
    if adapter:
        from peft import PeftModel
        model = PeftModel.from_pretrained(model, adapter)
    model.eval()
    _M.update(tok=tok, model=model, ids=answer_token_ids(tok), has_adapter=bool(adapter))
    return _M


def fast() -> bool:
    """True neu co GPU (du nhanh de cham ca B va D o tab 2)."""
    import torch
    return torch.cuda.is_available()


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
