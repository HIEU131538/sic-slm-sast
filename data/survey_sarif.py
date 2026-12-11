"""Khao sat nhanh SARIF tren Juliet: dem canh bao THAT/SAI theo (thu muc CWE, luat CodeQL).

Khac voi sarif_to_alerts.py: KHONG loc theo 3 nhom CWE cua de tai, KHONG an danh, KHONG ghi jsonl.
Muc dich: xem CWE nao / luat nao cua CodeQL sinh nhieu canh bao SAI (de chon pham vi du lieu).

  python -m data.survey_sarif --juliet-root $JULIET data/raw/pilot_cwe134.sarif data/raw/pilot_cwe121.sarif
  python -m data.survey_sarif --juliet-root $JULIET --csv data/raw/survey.csv data/raw/*.sarif
"""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from data.find_function import find_enclosing_function
from data.sarif_to_alerts import collect_rules, label_from_function, loc_of, parse_testcase, uri_to_path


FAMILY = {  # CWE cua thu muc Juliet -> cac CWE cua luat duoc coi la "dung loai loi"
    121: {119, 120, 121, 122, 131, 787, 805}, 122: {119, 120, 121, 122, 131, 787, 805},
    190: {190, 191, 680}, 191: {190, 191}, 415: {415, 416}, 416: {415, 416},
}


def on_target(prefix: str, cwes: list[int]) -> bool:
    if not prefix.startswith("CWE"):
        return False
    n = int(prefix[3:])
    return bool(set(cwes) & FAMILY.get(n, {n}))


def survey(sarif_paths: list[Path], root: Path):
    # (juliet_prefix, rule_id) -> Counter(real/false/helper/other)
    table: dict[tuple[str, str], Counter] = defaultdict(Counter)
    rule_cwes: dict[str, list[int]] = {}
    examples: dict[tuple[str, str], str] = {}
    seen = set()
    for sp in sarif_paths:
        sarif = json.loads(sp.read_text())
        for run in sarif.get("runs", []):
            rules = collect_rules(run)
            for res in run.get("results", []):
                rid = res.get("ruleId") or res.get("rule", {}).get("id")
                rule_cwes[rid] = rules.get(rid, {}).get("cwes", [])
                uri, line, _ = loc_of(res["locations"][0])
                if (uri, line, rid) in seen:
                    continue
                seen.add((uri, line, rid))
                path = uri_to_path(uri, root)
                tc = parse_testcase(path.name)
                if tc is None or "testcasesupport" in uri:
                    table[("(khac)", rid)]["other"] += 1
                    continue
                key = (tc["prefix"], rid)
                fn = find_enclosing_function(str(path), line) if path.exists() else None
                if fn is None:
                    table[key]["other"] += 1
                    continue
                lab = label_from_function(fn[0])
                if lab == 1:
                    table[key]["real"] += 1
                elif lab == 0:
                    table[key]["false"] += 1
                    examples.setdefault(key, f"{path.name}:{line} ({fn[0]})")
                else:
                    table[key]["helper"] += 1
    return table, rule_cwes, examples


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("sarif", nargs="+", type=Path)
    ap.add_argument("--juliet-root", required=True, type=Path)
    ap.add_argument("--csv", type=Path, default=None)
    a = ap.parse_args(argv)
    table, rule_cwes, examples = survey(a.sarif, a.juliet_root.expanduser())

    rows = []
    for (prefix, rid), c in table.items():
        rows.append({"juliet_dir": prefix, "rule_id": rid,
                     "rule_cwes": " ".join(f"CWE-{x}" for x in rule_cwes.get(rid, [])),
                     "on_target": "Y" if on_target(prefix, rule_cwes.get(rid, [])) else "",
                     "real": c["real"], "false": c["false"], "helper": c["helper"], "other": c["other"],
                     "example_false": examples.get((prefix, rid), "")})
    rows.sort(key=lambda r: (r["juliet_dir"], -(r["real"] + r["false"])))

    print(f"{'thu muc':<9} {'luat CodeQL':<44} {'CWE cua luat':<22} {'dung':>4} {'that':>5} {'sai':>5} {'helper':>6} {'khac':>5}")
    for r in rows:
        print(f"{r['juliet_dir']:<9} {r['rule_id']:<44} {r['rule_cwes'][:22]:<22} "
              f"{r['on_target']:>4} {r['real']:>5} {r['false']:>5} {r['helper']:>6} {r['other']:>5}")
    tot = Counter()
    for r in rows:
        if r["on_target"]:
            tot[(r["juliet_dir"], "real")] += r["real"]
            tot[(r["juliet_dir"], "false")] += r["false"]
    print("\nTong theo thu muc - CHI luat dung loai loi (cot 'dung' = Y):")
    for d in sorted({r["juliet_dir"] for r in rows if r["juliet_dir"].startswith("CWE")}):
        print(f"  {d:<9} that={tot[(d, 'real')]:>6}  sai={tot[(d, 'false')]:>6}")
    print("\nVi du canh bao SAI (1 cai moi cap thu muc/luat):")
    for (prefix, rid), ex in sorted(examples.items()):
        print(f"  {prefix:<9} {rid:<44} {ex}")
    if a.csv:
        a.csv.parent.mkdir(parents=True, exist_ok=True)
        with a.csv.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["juliet_dir"])
            w.writeheader(); w.writerows(rows)
        print(f"\nDa ghi {a.csv}")


if __name__ == "__main__":
    main()
