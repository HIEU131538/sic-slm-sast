"""Lay mau can bang cho chay thu (pilot) va ghi danh sach bien the chuc nang da dung.

  python -m data.sample_pilot --alerts data/processed/alerts_*_all.jsonl \
      --out data/pilot/alerts_pilot.jsonl --per-cell 8 --families-per-pool 2

Cach lay (v1.2): don vi la HO BIEN THE (xem data/split.py: CWE-121 va CWE-122 chung 1 pool).
  - Moi pool chon toi da F ho: uu tien ho co mat o moi nhom cua pool, co nhieu ca 2 nhan nhat.
  - Ho "hiem" (co canh bao sai cua CodeQL) chi duoc chon toi da max(1, 20% so ho hiem cua pool),
    de phan lon canh bao sai cua CodeQL con lai cho val/test.
  - Tu cac ho da chon, lay toi da --per-cell canh bao cho moi o (nhom, cong cu, nhan).

QUAN TRONG: cac bien the trong pilot duoc dung de chinh prompt, nen phai nam o tap TRAIN khi chia
du lieu (data/split.py doc data/pilot/pilot_variants.txt va xep ca ho cua chung vao train).
"""
import argparse
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from data.split import family, stratum


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True, type=Path, nargs="+")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--per-cell", type=int, default=8, help="so canh bao moi o (nhom, cong cu, nhan)")
    ap.add_argument("--families-per-pool", type=int, default=2)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args(argv)

    rows = [json.loads(l) for p in a.alerts for l in p.open() if l.strip()]
    rng = random.Random(a.seed)

    lab = defaultdict(Counter)          # (pool, ho) -> Counter(nhan)
    groups = defaultdict(set)           # (pool, ho) -> cac nhom co mat
    pool_groups = defaultdict(set)
    rare = set()
    for r in rows:
        pf = family(r["cwe_group"], r["functional_variant"])
        lab[pf][r["label"]] += 1
        groups[pf].add(r["cwe_group"])
        pool_groups[pf[0]].add(r["cwe_group"])
        if stratum(r):
            rare.add(pf)

    chosen = set()
    for pool in sorted(pool_groups):
        fams = [pf for pf in lab if pf[0] == pool]
        cap_rare = max(1, int(0.2 * sum(1 for pf in fams if pf in rare)))
        order = sorted(fams, key=lambda pf: (-len(groups[pf]), -min(lab[pf][0], lab[pf][1]),
                                             -sum(lab[pf].values()), pf[1]))
        n_rare = 0
        for pf in order:
            if len([c for c in chosen if c[0] == pool]) >= a.families_per_pool:
                break
            if pf in rare:
                if n_rare >= cap_rare:
                    continue
                n_rare += 1
            chosen.add(pf)

    cells = defaultdict(list)
    for r in rows:
        if family(r["cwe_group"], r["functional_variant"]) in chosen:
            cells[(r["cwe_group"], r.get("tool", "codeql"), r["label"])].append(r)
    picked = []
    for k in sorted(cells):
        pool = sorted(cells[k], key=lambda r: r["alert_id"])
        rng.shuffle(pool)
        picked += pool[: a.per_cell]

    picked.sort(key=lambda r: r["alert_id"])
    for r in picked:
        r["split"] = "train"       # pilot luon thuoc train
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("w") as f:
        for r in picked:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    # ghi MOI bien the thuoc cac ho da chon (khong chi bien the co trong mau)
    variants = sorted({f'{r["cwe_group"]}\t{r["functional_variant"]}' for r in rows
                       if family(r["cwe_group"], r["functional_variant"]) in chosen})
    (a.out.parent / "pilot_variants.txt").write_text("\n".join(variants) + "\n")

    print(f"Pilot: {len(picked)} canh bao, {len(chosen)} ho / {len(variants)} bien the -> "
          f"{a.out.parent / 'pilot_variants.txt'}")
    for pf in sorted(chosen):
        print(f"  ho {pf[0]:8s} {pf[1]:32s} {'(hiem)' if pf in rare else ''}")
    c = Counter((r["cwe_group"], r.get("tool", "codeql"), r["label"]) for r in picked)
    for (g, t, y), n in sorted(c.items()):
        print(f"  {g:8s} {t:10s} {'that' if y else 'sai '} = {n}")


if __name__ == "__main__":
    main()
