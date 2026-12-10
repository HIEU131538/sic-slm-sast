"""Xem nhanh ket qua mot lan chay (dung khi chinh prompt, KHONG thay cho eval/evaluate.py).

  python -m model.inspect_scores --alerts data/pilot/alerts_pilot.jsonl --preds runs/B-pilot-v1.jsonl

In ra: ma tran nham lan tai tau=0.5, recall, FPRR, AUPRC, phan bo diem s theo nhan,
va cac ca sai tu tin nhat de doc tay (phan tich loi).
"""
import argparse
import json
from pathlib import Path


def auprc(labels, scores):
    pairs = sorted(zip(scores, labels), key=lambda x: -x[0])
    P = sum(labels)
    if P == 0:
        return float("nan")
    tp = 0; ap = 0.0
    for k, (_, y) in enumerate(pairs, 1):
        if y == 1:
            tp += 1; ap += tp / k
    return ap / P


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", nargs="+", required=True, type=Path)
    ap.add_argument("--preds", required=True, type=Path)
    ap.add_argument("--tau", type=float, default=0.5)
    ap.add_argument("--show-errors", type=int, default=5)
    a = ap.parse_args(argv)

    al = {}
    for p in a.alerts:
        for l in p.open():
            r = json.loads(l); al[r["alert_id"]] = r
    rows = [json.loads(l) for l in a.preds.open()]
    rows = [r for r in rows if r["alert_id"] in al]
    ys = [al[r["alert_id"]]["label"] for r in rows]
    ss = [1.0 if r["score"] is None else r["score"] for r in rows]   # loi -> giu
    pr = [int(s >= a.tau) for s in ss]
    TP = sum(1 for y, p in zip(ys, pr) if y == 1 and p == 1); FN = sum(ys) - TP
    FP = sum(1 for y, p in zip(ys, pr) if y == 0 and p == 1); TN = len(ys) - sum(ys) - FP
    rec = TP / (TP + FN) if TP + FN else 0; fprr = TN / (TN + FP) if TN + FP else 0
    print(f"n={len(rows)}  that={sum(ys)}  sai={len(ys)-sum(ys)}  loi_xu_ly={sum(r['score'] is None for r in rows)}")
    print(f"tau={a.tau}:  TP={TP} FN={FN} FP={FP} TN={TN}   Recall={rec:.3f}  FPRR={fprr:.3f}  AUPRC={auprc(ys, ss):.3f}")

    print("\nPhan bo diem s (# = 1 canh bao):")
    for lab, name in ((1, "that"), (0, "sai ")):
        buckets = [0] * 10
        for y, s in zip(ys, ss):
            if y == lab:
                buckets[min(9, int(s * 10))] += 1
        print(f"  {name}: " + " ".join(f"{i/10:.1f}:{'#'*b}" for i, b in enumerate(buckets) if b))
    tops = [r["raw_output"] for r in rows]
    print("  token sinh ra nhieu nhat:", {t: tops.count(t) for t in sorted(set(tops), key=tops.count, reverse=True)[:5]})

    errs = sorted([(abs(s - y), r["alert_id"], y, s) for r, y, s in zip(rows, ys, ss) if int(s >= a.tau) != y],
                  reverse=True)[: a.show_errors]
    if errs:
        print("\nCa sai tu tin nhat (doc tay de hieu vi sao):")
        for _, aid, y, s in errs:
            print(f"  {aid}  nhan={y}  s={s:.3f}  rule={al[aid]['rule_id']}  fv={al[aid]['functional_variant']}")


if __name__ == "__main__":
    main()
