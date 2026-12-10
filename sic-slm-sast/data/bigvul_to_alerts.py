"""Chuyen canh bao CodeQL tren MOT du an Big-Vul (da checkout commit TRUOC khi va) thanh alerts .jsonl.

Big-Vul la Test 2 (ma that): KHONG dung de train hay chinh prompt/nguong.

Dau vao
  --sarif       SARIF cua CodeQL chay tren repo o commit cha cua commit va (commit_id^)
  --repo        thu muc repo da checkout o commit do
  --candidates  data/bigvul/candidates.csv (Ban 2 tao bang data/bigvul_filter.py), cac cot:
                project, repo_url, commit_id, cve_id, cwe_id, func_before, lines_before
  --commit      commit_id dang xu ly (chi lay cac dong candidates cua commit nay)

Nhan tu dong (heuristic, PHAI kiem tra tay sau do):
  1 = canh bao nam trong ham bi va (khop func_before) VA nam dung dong bi ban va sua (hoac cach <= --near dong)
  0 = canh bao nam trong ham KHONG bi va trong commit nay
  ham bi va nhung canh bao xa dong bi sua -> loai (ly do: uncertain_in_vuln_func)
label_source = "bigvul-patch-heuristic"; sau kiem tra tay doi thanh "manual".

  python -m data.bigvul_to_alerts --sarif data/raw/bigvul_<project>.sarif --repo ~/bigvul_repos/<project> \
      --candidates data/bigvul/candidates.csv --commit <commit_id> \
      --out data/bigvul/alerts_<project>.jsonl --max-negatives 30
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import re
import sys
from collections import Counter
from pathlib import Path

from data.find_function import find_enclosing_function, strip_comments
from data.sarif_to_alerts import GROUPS, FileCache, collect_rules, loc_of, rule_group, uri_to_path

ALERT_MARK = " /* ALERT */"
CWE_NUM_RE = re.compile(r"(\d+)")
csv.field_size_limit(10**8)


def norm(code: str) -> str:
    """Bo comment va khoang trang de so khop ham giua Big-Vul va repo."""
    return re.sub(r"\s+", "", strip_comments(code, ".c"))


def signature(code: str) -> str:
    head = code.split("{", 1)[0]
    return re.sub(r"\s+", " ", head).strip()


def cwe_to_group(cwe_id: str) -> str | None:
    m = CWE_NUM_RE.search(cwe_id or "")
    return rule_group([int(m.group(1))]) if m else None


def patched_lines(func_code: str, func_start: int, lines_before: str) -> set[int]:
    """So dong (trong file) bi ban va sua. lines_before co the la text cac dong hoac so dong."""
    raw = (lines_before or "").strip()
    nums = [e for e in re.split(r"[\s,;]+", raw) if e]
    if nums and all(e.isdigit() for e in nums):                      # dang so dong (tuong doi trong ham)
        return {func_start + int(e) - 1 for e in nums}
    out = set()
    wanted = {re.sub(r"\s+", "", e) for e in raw.split("\n") if e.strip()}
    for i, line in enumerate(func_code.split("\n")):
        if re.sub(r"\s+", "", line) and re.sub(r"\s+", "", line) in wanted:
            out.add(func_start + i)
    return out


def load_candidates(path: Path, commit: str) -> list[dict]:
    with path.open(newline="") as f:
        rows = [r for r in csv.DictReader(f) if r["commit_id"].strip() == commit.strip()]
    if not rows:
        raise SystemExit(f"Khong co dong nao trong {path} cho commit {commit}")
    return rows


def convert(sarif_path: Path, repo: Path, cands: list[dict], max_neg: int, seed: int = 42, near: int = 0):
    sarif = json.loads(sarif_path.read_text())
    vuln = [{**c, "_norm": norm(c["func_before"]), "_sig": signature(c["func_before"]),
             "_group": cwe_to_group(c["cwe_id"])} for c in cands]
    project = cands[0]["project"]
    pos, neg, excluded, seen = [], [], [], set()

    for run in sarif.get("runs", []):
        rules = collect_rules(run)
        for res in run.get("results", []):
            rid = res.get("ruleId") or res.get("rule", {}).get("id")
            rinfo = rules.get(rid, {"cwes": [], "kind": "problem"})
            rgroup = rule_group(rinfo["cwes"])
            if rgroup is None:
                continue
            uri, line, end_line = loc_of(res["locations"][0])
            row = {"file": uri, "line": line, "rule_id": rid}
            if (uri, line, rid) in seen:
                excluded.append({**row, "reason": "duplicate"}); continue
            seen.add((uri, line, rid))
            path = uri_to_path(uri, repo)
            if not path.exists():
                excluded.append({**row, "reason": "file_missing"}); continue
            fn = find_enclosing_function(str(path), line)
            if fn is None:
                excluded.append({**row, "reason": "no_function"}); continue
            fname, fstart, _fend, fcode = fn

            match = next((v for v in vuln if v["_norm"] == norm(fcode)), None) or \
                    next((v for v in vuln if v["_sig"] and v["_sig"] == signature(fcode)), None)
            label, cve, cwe = 0, "", ""
            if match is not None:
                if match["_group"] != rgroup:
                    excluded.append({**row, "reason": "off_target"}); continue
                hit = any(abs(line - p) <= near for p in patched_lines(fcode, fstart, match["lines_before"]))
                if not hit:
                    excluded.append({**row, "reason": "uncertain_in_vuln_func"}); continue
                label, cve, cwe = 1, match["cve_id"], match["cwe_id"]

            lines = strip_comments(fcode, path.suffix.lower() or ".c").split("\n")
            idx = line - fstart
            if 0 <= idx < len(lines):
                lines[idx] = lines[idx].rstrip() + ALERT_MARK
            steps = []
            flows = res.get("codeFlows") or []
            if flows:
                cache = FileCache()
                for tl in flows[0]["threadFlows"][0]["locations"]:
                    suri, sline, _ = loc_of(tl["location"])
                    sp = uri_to_path(suri, repo)
                    code = ""
                    if sp.exists():
                        ls = cache.stripped_lines(sp)
                        code = ls[sline - 1].strip() if 1 <= sline <= len(ls) else ""
                    steps.append({"file": Path(suri).name, "line": sline, "code": code})
            rec = {
                "schema_version": "1.0", "alert_id": None, "source": "real-world",
                "project": project, "testcase_id": cve or f"{project}:{fname}",
                "cwe_group": rgroup, "functional_variant": project, "flow_variant": None,
                "rule_id": rid,
                "rule_kind": rinfo["kind"] if rinfo["kind"] in ("problem", "path-problem") else "problem",
                "rule_cwes": [f"CWE-{c}" for c in rinfo["cwes"]],
                "message": res.get("message", {}).get("text", ""),
                "location": {"file": uri, "start_line": line, "end_line": end_line},
                "function_name_raw": fname, "function_start_line": fstart,
                "function_code": "\n".join(l.rstrip() for l in lines),
                "dataflow_path": steps, "label": label,
                "label_source": "bigvul-patch-heuristic", "manual_check": None, "split": "real",
            }
            (pos if label == 1 else neg).append(rec)

    rng = random.Random(seed)
    neg.sort(key=lambda r: (r["location"]["file"], r["location"]["start_line"], r["rule_id"]))
    rng.shuffle(neg)
    dropped = max(0, len(neg) - max_neg)
    records = pos + neg[:max_neg]
    records.sort(key=lambda r: (r["location"]["file"], r["location"]["start_line"], r["rule_id"]))
    return records, excluded, dropped


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sarif", required=True, type=Path)
    ap.add_argument("--repo", required=True, type=Path)
    ap.add_argument("--candidates", required=True, type=Path)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--max-negatives", type=int, default=30,
                    help="so canh bao nhan 0 toi da giu lai (lay mau ngau nhien, seed 42)")
    ap.add_argument("--near", type=int, default=0, help="cho phep lech toi da N dong so voi dong bi va")
    ap.add_argument("--id-start", type=int, default=1, help="so thu tu alert_id bat dau (khi gop nhieu du an)")
    a = ap.parse_args(argv)

    cands = load_candidates(a.candidates, a.commit)
    records, excluded, dropped = convert(a.sarif, a.repo.expanduser(), cands, a.max_negatives, near=a.near)
    for i, r in enumerate(records, a.id_start):
        r["alert_id"] = f"bv-{i:05d}"
    import jsonschema
    schema = json.loads((Path(__file__).resolve().parents[1] / "schema/alert.schema.json").read_text())
    for r in records:
        jsonschema.validate(r, schema)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("w") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with a.out.with_suffix(".excluded.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["file", "line", "rule_id", "reason"])
        w.writeheader(); w.writerows(excluded)
    n1 = sum(r["label"] for r in records)
    print(f"{cands[0]['project']} @ {a.commit[:10]}: {len(records)} canh bao ({n1} ung vien THAT, "
          f"{len(records)-n1} ung vien SAI; bo bot {dropped} ung vien sai do --max-negatives)")
    print(f"Bi loai: {dict(Counter(e['reason'] for e in excluded))}")
    print("Nho: nhan la heuristic -> kiem tra tay truoc khi dung (xem the viec, muc Big-Vul).")
    if n1 == 0:
        print("[canh bao] Khong co canh bao nao trung dong bi va: CodeQL co the khong bao loi nay.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
