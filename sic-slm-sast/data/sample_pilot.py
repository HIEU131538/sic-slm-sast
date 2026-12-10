"""Lay mau can bang cho chay thu (pilot) va ghi danh sach bien the chuc nang da dung.

  python -m data.sample_pilot --alerts data/pilot/alerts_cwe78_all.jsonl \
      --out data/pilot/alerts_pilot.jsonl --per-label 30

QUAN TRONG: cac bien the chuc nang trong pilot se duoc dung de chinh prompt, nen phai
nam o tap TRAIN khi chia du lieu that (data/split.py doc file data/pilot/pilot_variants.txt).
"""
import argparse
import json
import random
from pathlib import Path


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--per-label", type=int, default=30)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args(argv)

    rows = [json.loads(l) for l in a.alerts.open()]
    rng = random.Random(a.seed)
    picked = []
    for lab in (1, 0):
        pool = sorted([r for r in rows if r["label"] == lab], key=lambda r: r["alert_id"])
        rng.shuffle(pool)
        picked += pool[: a.per_label]
    picked.sort(key=lambda r: r["alert_id"])
    for r in picked:
        r["split"] = "train"       # pilot luon thuoc train
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("w") as f:
        for r in picked:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    variants = sorted({f'{r["cwe_group"]}\t{r["functional_variant"]}' for r in picked})
    (a.out.parent / "pilot_variants.txt").write_text("\n".join(variants) + "\n")
    n1 = sum(r["label"] for r in picked)
    print(f"Pilot: {len(picked)} canh bao ({n1} that, {len(picked)-n1} sai), "
          f"{len(variants)} bien the chuc nang -> {a.out.parent/'pilot_variants.txt'}")


if __name__ == "__main__":
    main()
