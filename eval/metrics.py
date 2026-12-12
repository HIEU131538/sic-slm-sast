"""Cac ham tinh metric cho bai toan loc canh bao (v1.2). Co test o eval/tests/test_metrics.py.

Quy uoc (docs/02_TheViec_Ban2 muc 3 + docs/CAP_NHAT_BAN2_v1.2.md):
  - Lop duong = canh bao THAT (label 1). pred = 1 nghia la GIU canh bao.
  - pred tinh lai tu score: pred = 1 neu score >= tau. Loi xu ly (parse_ok False / score rong) -> GIU (pred 1).
  - Mau so bang 0 -> NaN (in ra "--"), khong phai 0.0.
  - Nguong conformal theo lop (thay tau95): xem conformal_tau().
  - Bootstrap theo CUM (ho bien the), McNemar chinh xac (nhi thuc).
Chi dung numpy (+ scikit-learn cho AUPRC) de chay duoc tren may ca nhan va Colab.
"""
from __future__ import annotations

import math
from typing import Callable, Sequence

import numpy as np

NAN = float("nan")


def to_pred(score: Sequence, parse_ok: Sequence | None = None, tau: float = 0.5) -> np.ndarray:
    """R2 + R3: pred = 1 neu score >= tau; score None/NaN hoac parse_ok False -> 1 (giu)."""
    s = np.array([np.nan if v is None else v for v in score], dtype=float)
    pred = (s >= tau).astype(int)
    bad = np.isnan(s)
    if parse_ok is not None:
        bad |= ~np.asarray(parse_ok, dtype=bool)
    pred[bad] = 1
    return pred


def confusion(label, pred) -> dict:
    y = np.asarray(label, dtype=int); p = np.asarray(pred, dtype=int)
    return {"tp": int(((p == 1) & (y == 1)).sum()), "fp": int(((p == 1) & (y == 0)).sum()),
            "tn": int(((p == 0) & (y == 0)).sum()), "fn": int(((p == 0) & (y == 1)).sum())}


def _div(a, b):
    return a / b if b else NAN


def compute(label, pred, score=None) -> dict:
    """Recall, precision, f1, fprr, missed, mcc, auprc, auroc (+ ma tran nham lan, n)."""
    c = confusion(label, pred)
    tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
    r = _div(tp, tp + fn)
    pr = _div(tp, tp + fp)
    f1 = NAN if math.isnan(r) or math.isnan(pr) else (_div(2 * pr * r, pr + r) if pr + r else 0.0)
    den = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)
    mcc = (tp * tn - fp * fn) / math.sqrt(den) if den else NAN
    out = {"n": tp + fp + tn + fn, **c, "recall": r, "precision": pr, "f1": f1,
           "fprr": _div(tn, tn + fp), "missed": fn, "mcc": mcc, "auprc": NAN, "auroc": NAN}
    if score is not None:
        y = np.asarray(label, dtype=int)
        s = np.array([np.nan if v is None else v for v in score], dtype=float)
        ok = ~np.isnan(s)
        if ok.any() and len(set(y[ok])) == 2:
            from sklearn.metrics import average_precision_score, roc_auc_score
            out["auprc"] = float(average_precision_score(y[ok], s[ok]))
            out["auroc"] = float(roc_auc_score(y[ok], s[ok]))
    return out


def conformal_tau(pos_scores: Sequence[float], alpha: float = 0.05) -> float:
    """Nguong conformal theo lop cho lop THAT.

    s_(1) <= ... <= s_(n) la diem cua cac canh bao that tren tap hieu chinh (val).
    k = floor(alpha*(n+1)); k == 0 -> tau = 0 (giu het); nguoc lai tau = s_(k).
    Neu val va test hoan doi duoc: P(score_test >= tau | that) >= 1 - alpha.
    (Tuong duong luong tu ceil((n+1)(1-alpha)) cua diem 'la' 1 - score trong split conformal.)
    """
    s = np.sort(np.array([v for v in pos_scores if v is not None and not math.isnan(v)], dtype=float))
    k = math.floor(alpha * (len(s) + 1))
    return 0.0 if k == 0 else float(s[k - 1])


def bootstrap_ci(clusters: Sequence, fn: Callable[[np.ndarray], float], n_boot: int = 1000,
                 seed: int = 42, level: float = 0.95) -> tuple[float, float]:
    """CI bootstrap lay mau lai theo CUM. clusters[i] = cum cua phan tu i (vd ho bien the).
    fn(idx) tinh metric tren cac chi so idx (co lap lai). Bo qua mau cho ket qua NaN."""
    cl = np.asarray(clusters)
    uniq, inv = np.unique(cl, return_inverse=True)
    members = [np.flatnonzero(inv == j) for j in range(len(uniq))]
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(n_boot):
        pick = rng.integers(0, len(uniq), len(uniq))
        idx = np.concatenate([members[j] for j in pick])
        v = fn(idx)
        if not math.isnan(v):
            vals.append(v)
    if not vals:
        return NAN, NAN
    a = (1 - level) / 2
    return float(np.quantile(vals, a)), float(np.quantile(vals, 1 - a))


def mcnemar_exact(correct_a, correct_b) -> float:
    """McNemar chinh xac (hai phia) tren cac cap bat dong: b = A dung/B sai, c = A sai/B dung."""
    a = np.asarray(correct_a, dtype=bool); b_ = np.asarray(correct_b, dtype=bool)
    b = int((a & ~b_).sum()); c = int((~a & b_).sum())
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, p)


def fmt_pct(v) -> str:
    return "--" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{100 * v:.1f}"


def fmt3(v) -> str:
    return "--" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.3f}"
