"""Lay mau canh bao de KIEM TRA TAY nhan tu dong -> data/manual_check.csv (Ban 1 dien).

  python -m data.sample_manual --data-dir data/processed --out data/manual_check.csv --per-cell 12

Moi o (nhom CWE, cong cu, nhan tu dong) lay toi da --per-cell canh bao (seed 42), tu ca 3 tap.
KIEM "MU": file KHONG co nhan tu dong va ten ham, de nguoi kiem khong bi anh huong. Nguoi kiem dien
label_manual (1 / 0 / ?) va note; data/stats.py tu so voi nhan tu dong (theo alert_id).
Mo FILE GOC tai cot file:line (code chua an danh) de kiem.
"""
import argparse
import csv
import json
import random
from collections import defaultdict
from pathlib import Path

COLS = ["alert_id", "cwe_group", "tool", "rule_id", "file", "line", "label_manual", "note"]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path("data/processed"))
    ap.add_argument("--out", type=Path, default=Path("data/manual_check.csv"))
    ap.add_argument("--per-cell", type=int, default=12)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args(argv)
    if a.out.exists():
        raise SystemExit(f"{a.out} da ton tai - khong ghi de (co the da co nguoi dien). Xoa tay neu chac chan.")

    cells = defaultdict(list)
    for s in ("train", "val", "test"):
        for l in (a.data_dir / f"{s}.jsonl").open():
            r = json.loads(l)
            cells[(r["cwe_group"], r.get("tool", "codeql"), r["label"])].append(r)
    rng = random.Random(a.seed)
    picked = []
    for k in sorted(cells):
        pool = sorted(cells[k], key=lambda r: r["alert_id"])
        rng.shuffle(pool)
        picked += pool[: a.per_cell]
    rng.shuffle(picked)            # tron thu tu de nguoi kiem khong doan nhan theo vi tri

    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(COLS)
        for r in picked:
            w.writerow([r["alert_id"], r["cwe_group"], r.get("tool", "codeql"), r["rule_id"],
                        r["location"]["file"], r["location"]["start_line"], "", ""])
    print(f"{len(picked)} canh bao -> {a.out}")


if __name__ == "__main__":
    main()
