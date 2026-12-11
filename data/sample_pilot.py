"""Lay mau can bang cho chay thu (pilot) va ghi danh sach bien the chuc nang da dung.

  python -m data.sample_pilot --alerts data/pilot/alerts_all.jsonl \
      --out data/pilot/alerts_pilot.jsonl --per-label 15 --variants-per-group 2

Cach lay (v1.1): voi MOI nhom CWE, chon toi da V bien the chuc nang co nhieu ca 2 nhan nhat,
roi lay toi da --per-label canh bao moi nhan tu cac bien the do. Nhom chi co 1 nhan (vd CWE-78
chi co canh bao that) van duoc lay phan nhan dang co.

QUAN TRONG: cac bien the chuc nang trong pilot se duoc dung de chinh prompt, nen phai
nam o tap TRAIN khi chia du lieu that (data/split.py doc file data/pilot/pilot_variants.txt).
Vi vay chi nen lay it bien the (mac dinh 2 moi nhom).
"""
import argparse
import json
import random
from collections import Counter, defaultdict
from pathlib import Path


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True, type=Path, nargs="+")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--per-label", type=int, default=15, help="so canh bao moi nhan, MOI nhom CWE")
    ap.add_argument("--variants-per-group", type=int, default=2)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args(argv)

    rows = [json.loads(l) for p in a.alerts for l in p.open()]
    rng = random.Random(a.seed)
    by_group = defaultdict(list)
    for r in rows:
        by_group[r["cwe_group"]].append(r)

    picked = []
    for g in sorted(by_group):
        cnt = defaultdict(Counter)
        for r in by_group[g]:
            cnt[r["functional_variant"]][r["label"]] += 1
        # uu tien bien the co ca 2 nhan, roi den bien the nhieu canh bao
        order = sorted(cnt, key=lambda v: (-min(cnt[v][0], cnt[v][1]), -sum(cnt[v].values()), v))
        chosen = set(order[: a.variants_per_group])
        for lab in (1, 0):
            pool = sorted([r for r in by_group[g] if r["functional_variant"] in chosen and r["label"] == lab],
                          key=lambda r: r["alert_id"])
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

    print(f"Pilot: {len(picked)} canh bao, {len(variants)} bien the chuc nang -> {a.out.parent/'pilot_variants.txt'}")
    c = Counter((r["cwe_group"], r.get("tool", "codeql"), r["label"]) for r in picked)
    for (g, t, lab), n in sorted(c.items()):
        print(f"  {g:8s} {t:10s} {'that' if lab else 'sai '} = {n}")


if __name__ == "__main__":
    main()
