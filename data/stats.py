"""Thong ke du lieu va ghi paper/generated/dataset.tex (ten macro da chot, them Heap + theo cong cu).

  python -m data.stats --data-dir data/processed --manual data/manual_check.csv --paper paper

Doc {train,val,test}.jsonl (dau ra cua data/split.py) va excluded_*.csv (dau ra cua sarif_to_alerts).
Macro: \\Data<G><Truong> voi G = Cmd (CWE-78), Fmt (CWE-134), Buf (CWE-121), Heap (CWE-122), All;
  Truong = Alerts, Real, False, Groups (so bien the chuc nang), Train, Val, Test.
  Them: \\Data<T><Truong> voi T = Cq (CodeQL), Ff (Flawfinder), Truong = Alerts, Real, False, Train, Val, Test;
  \\DataCqPath (so canh bao CodeQL co data-flow path), \\DataFamilies, \\DataExcluded,
  \\DataExcl<Ly do> (bo dau gach duoi, vd ExclOfftarget), \\DataManualChecked, \\DataManualAgree.
Truong chua co du lieu -> \\tbd.
"""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from data.split import family

GROUP_MACRO = {"CWE-78": "Cmd", "CWE-134": "Fmt", "CWE-121": "Buf", "CWE-122": "Heap"}
TOOL_MACRO = {"codeql": "Cq", "flawfinder": "Ff"}
SPLITS = ("train", "val", "test")


def compute(rows):
    m = {}
    keys = [("All", rows)]
    for g, mac in GROUP_MACRO.items():
        keys.append((mac, [r for r in rows if r["cwe_group"] == g]))
    for t, mac in TOOL_MACRO.items():
        keys.append((mac, [r for r in rows if r.get("tool", "codeql") == t]))
    for mac, rs in keys:
        m[f"Data{mac}Alerts"] = len(rs)
        m[f"Data{mac}Real"] = sum(r["label"] == 1 for r in rs)
        m[f"Data{mac}False"] = sum(r["label"] == 0 for r in rs)
        if mac not in TOOL_MACRO.values():
            m[f"Data{mac}Groups"] = len({(r["cwe_group"], r["functional_variant"]) for r in rs})
        n = Counter(r["split"] for r in rs)
        for s in SPLITS:
            m[f"Data{mac}{s.capitalize()}"] = n[s]
    m["DataCqPath"] = sum(1 for r in rows if r.get("tool", "codeql") == "codeql" and r.get("dataflow_path"))
    m["DataFamilies"] = len({family(r["cwe_group"], r["functional_variant"]) for r in rows})
    return m


def excluded(data_dir: Path):
    reasons = Counter()
    for p in sorted(data_dir.glob("excluded*.csv")):
        with p.open() as f:
            for row in csv.DictReader(f):
                reasons[row["reason"]] += 1
    return reasons


def manual(path: Path, rows):
    """So label_manual (Ban 1 dien, kiem mu) voi nhan tu dong theo alert_id."""
    if not path or not path.exists():
        return None, None
    auto = {r["alert_id"]: r["label"] for r in rows}
    checked = agree = 0
    with path.open() as f:
        for row in csv.DictReader(f):
            v = row.get("label_manual", "").strip()
            if v not in ("0", "1") or row["alert_id"] not in auto:
                continue
            checked += 1
            agree += int(v) == auto[row["alert_id"]]
    return checked, agree


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", type=Path, default=Path("data/processed"))
    ap.add_argument("--manual", type=Path, default=Path("data/manual_check.csv"))
    ap.add_argument("--paper", type=Path, default=Path("paper"))
    a = ap.parse_args(argv)

    rows = []
    for s in SPLITS:
        p = a.data_dir / f"{s}.jsonl"
        if not p.exists():
            raise SystemExit(f"Thieu {p} - chay data/split.py truoc")
        rows += [json.loads(l) for l in p.open() if l.strip()]
    m = compute(rows)
    reasons = excluded(a.data_dir)
    m["DataExcluded"] = sum(reasons.values())
    for r, n in reasons.items():
        name = {"w32": "windows"}.get(r, r)            # ten macro LaTeX khong duoc chua chu so
        m["DataExcl" + "".join(ch for ch in name.replace("_", "").capitalize() if ch.isalpha())] = n
    checked, agree = manual(a.manual, rows)
    m["DataManualChecked"] = checked
    m["DataManualAgree"] = agree

    out = a.paper / "generated" / "dataset.tex"
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = ["% FILE TU DONG SINH boi data/stats.py. KHONG SUA TAY."]
    for k, v in m.items():
        lines.append(f"\\newcommand{{\\{k}}}{{{v if v is not None else chr(92) + 'tbd'}}}")
    out.write_text("\n".join(lines) + "\n")

    print(f"{'':6} {'canh bao':>8} {'that':>6} {'sai':>6} {'bien the':>8} {'train':>6} {'val':>6} {'test':>6}")
    for mac in list(GROUP_MACRO.values()) + ["All"] + list(TOOL_MACRO.values()):
        g = m.get(f"Data{mac}Groups", "-")
        print(f"{mac:6} {m[f'Data{mac}Alerts']:>8} {m[f'Data{mac}Real']:>6} {m[f'Data{mac}False']:>6} "
              f"{g:>8} {m[f'Data{mac}Train']:>6} {m[f'Data{mac}Val']:>6} {m[f'Data{mac}Test']:>6}")
    print(f"Ho bien the: {m['DataFamilies']} · CodeQL co path: {m['DataCqPath']}")
    print("Bi loai: " + ", ".join(f"{r} {n}" for r, n in reasons.most_common()))
    print(f"Kiem tay: {checked if checked is not None else 'chua co'}"
          f"{'' if checked is None else f' (dong y {agree})'}")
    print(f"-> {out}")


if __name__ == "__main__":
    main()
