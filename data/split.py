"""Chia train/val/test theo "ho bien the" (seed 42, ~70/10/20 so canh bao moi pool).

  python -m data.split --alerts data/processed/alerts_*_all.jsonl --out-dir data/processed

Quy tac (v1.2, da chot):
  1. Don vi chia = HO BIEN THE. Moi canh bao cung ho -> cung 1 tap, du den tu CodeQL hay Flawfinder.
     - CWE-78, CWE-134: ho = functional_variant.
     - CWE-121 (stack) va CWE-122 (heap) chia CHUNG 1 pool, ho = functional_variant da bo tien to
       c_/cpp_ va bo cach cap phat (alloca/declare/malloc/new). Vi du CWE121 "CWE193_char_alloca_ncpy"
       va CWE122 "c_CWE193_char_ncpy" cung ho "CWE193_char_ncpy": ma gan nhu giong nhau, neu mot ben o
       train, mot ben o test thi mo hinh "da thay de" -> ro ri.
  2. Ho chua bien the trong data/pilot/pilot_variants.txt (Hieu dung de chinh prompt) -> TRAIN truoc.
  3. Cac ho con lai chia THEO TANG (stratified): trong moi pool, tach ho thanh 2 tang
     "co canh bao sai cua CodeQL" / "khong co". Moi tang: sap xep theo ten, xao bang random.Random(seed),
     lay ho cho test toi khi >= 20% so canh bao cua tang (it nhat 1 ho), roi val >= 10% (it nhat 1 ho),
     con lai train (ke ca ho pilot).
     Ly do: canh bao sai cua CodeQL chi nam trong it ho (strncpy/strcat, format); chia khong theo tang
     thi tap test co the khong con canh bao sai nao cua CodeQL (da xay ra voi seed 42).
  4. Kiem tra: khong ho/bien the nao o 2 tap; in bang that/sai theo nhom x cong cu x tap; canh bao neu
     val/test cua mot nhom (co du 2 nhan) bi thieu 1 nhan.

Dau ra: {train,val,test}.jsonl (truong "split" duoc ghi lai) + split_families.csv (de kiem tra).
"""
import argparse
import csv
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

POOLS = {"CWE-121": "buffer", "CWE-122": "buffer"}       # nhom chia chung pool
ALLOC_TOKENS = {"alloca", "declare", "malloc", "new"}
SPLITS = ("train", "val", "test")


def family(group: str, variant: str) -> tuple:
    """(pool, ho) cua mot bien the chuc nang."""
    pool = POOLS.get(group, group)
    if pool != "buffer":
        return pool, variant
    v = re.sub(r"^(c|cpp)_", "", variant)
    v = "_".join(t for t in v.split("_") if t not in ALLOC_TOKENS)
    return pool, v


def read_pilot(path: Path) -> set:
    out = set()
    if path and path.exists():
        for line in path.read_text().splitlines():
            if line.strip():
                g, v = line.split("\t")
                out.add(family(g, v))
    return out


def stratum(r) -> int:
    """1 neu la canh bao sai cua CodeQL (loai hiem, can co mat o ca 3 tap)."""
    return int(r.get("tool", "codeql") == "codeql" and r["label"] == 0)


def assign(rows, pilot_fams, seed=42, ratios=(0.70, 0.10, 0.20)):
    """Tra ve dict {(pool, ho): split}."""
    size = defaultdict(Counter)                  # pool -> Counter(ho -> so canh bao)
    rare = set()                                 # ho co canh bao sai cua CodeQL
    for r in rows:
        pf = family(r["cwe_group"], r["functional_variant"])
        size[pf[0]][pf[1]] += 1
        if stratum(r):
            rare.add(pf)
    strata = defaultdict(Counter)                # (pool, tang) -> Counter(ho -> n)
    for p in size:
        for f, n in size[p].items():
            strata[(p, int((p, f) in rare))][f] = n
    out = {}
    for key in sorted(strata):
        p = key[0]
        size_k = strata[key]
        total = sum(size_k.values())
        fams = sorted(size_k)
        rest = [f for f in fams if (p, f) not in pilot_fams]
        for f in fams:
            if (p, f) in pilot_fams:
                out[(p, f)] = "train"
        keep = 0 if len(rest) < len(fams) else 1     # chua co ho pilot -> chua lai >= 1 ho cho train
        random.Random(seed).shuffle(rest)
        # lay cho test truoc (>= 20% so canh bao, it nhat 1 ho), roi val (>= 10%, it nhat 1 ho),
        # con lai train -> tang nho (vd 5 ho) van co mat o ca 3 tap.
        i = 0
        for s_name, frac in (("test", ratios[2]), ("val", ratios[1])):
            got = 0
            while i < len(rest) - keep and (got == 0 or got < frac * total):
                out[(p, rest[i])] = s_name
                got += size_k[rest[i]]
                i += 1
        for f in rest[i:]:
            out[(p, f)] = "train"
    return out


def check(rows):
    """Tra ve (danh sach loi, danh sach canh bao)."""
    errors, warns = [], []
    where = defaultdict(set)
    for r in rows:
        where[(r["cwe_group"], r["functional_variant"])].add(r["split"])
        where[("fam",) + family(r["cwe_group"], r["functional_variant"])].add(r["split"])
    for k, s in where.items():
        if len(s) > 1:
            errors.append(f"{k} nam o {sorted(s)}")
    lab = defaultdict(Counter)
    for r in rows:
        lab[(r["cwe_group"], r.get("tool", "codeql"), r["split"])][r["label"]] += 1
    for g, tool in sorted({(k[0], k[1]) for k in lab}):
        has_both = all(sum(lab[(g, tool, s)][y] for s in SPLITS) > 0 for y in (0, 1))
        for s in ("val", "test"):
            c = lab[(g, tool, s)]
            if has_both and min(c[0], c[1]) == 0:
                warns.append(f"{g}/{tool} tap {s} thieu 1 nhan: that {c[1]}, sai {c[0]}")
    return errors, warns


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True, type=Path, nargs="+")
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--pilot", type=Path, default=Path("data/pilot/pilot_variants.txt"))
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args(argv)

    rows = [json.loads(l) for p in a.alerts for l in p.open() if l.strip()]
    ids = Counter(r["alert_id"] for r in rows)
    dup = [k for k, n in ids.items() if n > 1]
    if dup:
        raise SystemExit(f"LOI: alert_id trung ({len(dup)}), vd {dup[:3]}")
    pilot = read_pilot(a.pilot)
    if not pilot:
        print(f"CANH BAO: khong doc duoc bien the pilot tu {a.pilot}")
    fam_split = assign(rows, pilot, a.seed)
    for r in rows:
        r["split"] = fam_split[family(r["cwe_group"], r["functional_variant"])]

    errors, warns = check(rows)
    if errors:
        raise SystemExit("LOI RO RI:\n  " + "\n  ".join(errors[:20]))

    a.out_dir.mkdir(parents=True, exist_ok=True)
    rows.sort(key=lambda r: r["alert_id"])
    for s in SPLITS:
        with (a.out_dir / f"{s}.jsonl").open("w") as f:
            for r in rows:
                if r["split"] == s:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")

    fam_n = Counter(family(r["cwe_group"], r["functional_variant"]) for r in rows)
    fam_groups = defaultdict(set)
    for r in rows:
        fam_groups[family(r["cwe_group"], r["functional_variant"])].add(r["cwe_group"])
    with (a.out_dir / "split_families.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["pool", "family", "groups", "split", "n_alerts", "pilot"])
        for (p, fam), s in sorted(fam_split.items()):
            w.writerow([p, fam, "+".join(sorted(fam_groups[(p, fam)])), s, fam_n[(p, fam)],
                        int((p, fam) in pilot)])

    # bang tom tat
    t = defaultdict(Counter)
    for r in rows:
        t[(r["cwe_group"], r.get("tool", "codeql"), r["split"])][r["label"]] += 1
    print(f"{'nhom':8} {'cong cu':10} " + "  ".join(f"{s:>13}" for s in SPLITS))
    for g, tool in sorted({(k[0], k[1]) for k in t}):
        cells = [f"{t[(g, tool, s)][1]:>6}/{t[(g, tool, s)][0]:<6}" for s in SPLITS]
        print(f"{g:8} {tool:10} " + "  ".join(cells))
    n = Counter(r["split"] for r in rows)
    print("(o = that/sai)  Tong: " + ", ".join(f"{s} {n[s]} ({n[s]/len(rows):.0%})" for s in SPLITS))
    nf = Counter(s for s in fam_split.values())
    print(f"Ho bien the: {len(fam_split)} ({', '.join(f'{s} {nf[s]}' for s in SPLITS)}); pilot -> train: "
          f"{sum(1 for k in fam_split if k in pilot)}")
    print("Kiem tra ro ri: OK (khong bien the/ho nao nam o 2 tap)")
    for w_ in warns:
        print("CANH BAO:", w_)


if __name__ == "__main__":
    main()
