"""Chuyen ket qua SARIF cua CodeQL (chay tren Juliet) thanh file alerts .jsonl theo schema v1.0.

Lam dung cac quy tac da chot trong docs/01_TheViec_Ban1_DuLieu.md, muc 5:
  5.1 nhom CWE cua LUAT (tu tag external/cwe/cwe-N)
  5.2 thong tin TEST CASE tu ten file
  5.3 ham chua canh bao (tree-sitter)
  5.4 gan nhan theo ten ham bad/good
  5.5 gop trung (file, dong, luat)
  5.6 an danh hoa (xoa comment, doi ten dinh danh lo nhan, danh dau /* ALERT */)
  5.7 ghi .jsonl + excluded.csv, kiem tra schema

Chay tu thu muc goc repo:
  python -m data.sarif_to_alerts --sarif data/raw/results.sarif --juliet-root ~/datasets/juliet \
      --out data/processed/alerts_all.jsonl --excluded data/processed/excluded.csv
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlparse

from data.find_function import find_enclosing_function, strip_comments

REPO = Path(__file__).resolve().parents[1]
GROUPS = {k: v for k, v in json.loads((REPO / "configs/cwe_groups.json").read_text()).items()
          if not k.startswith("_")}
PREFIX_TO_GROUP = {v["juliet_prefix"]: g for g, v in GROUPS.items()}

FILE_RE = re.compile(r"^(CWE\d+)_(.+?)__(.+)_(\d{2})([a-z]?)(?:_(?:bad|good\w*))?\.(c|cpp)$")
CWE_TAG_RE = re.compile(r"external/cwe/cwe-0*(\d+)$", re.I)
LEAK_RE = re.compile(r"(?i)(bad|good|cwe\d*|g2b|b2g|omit)")
IDENT_RE = re.compile(r"\b[A-Za-z_]\w*\b")
ALERT_MARK = " /* ALERT */"


# ----------------------------------------------------------------------------- SARIF
def collect_rules(run: dict) -> dict:
    """{rule_id: {"cwes": [int], "kind": str}} tu driver.rules va extensions[*].rules."""
    comps = [run.get("tool", {}).get("driver", {})] + run.get("tool", {}).get("extensions", [])
    rules = {}
    for comp in comps:
        for r in comp.get("rules", []) or []:
            props = r.get("properties", {}) or {}
            cwes = sorted({int(m.group(1)) for t in props.get("tags", [])
                           for m in [CWE_TAG_RE.search(t)] if m})
            rules[r["id"]] = {"cwes": cwes, "kind": props.get("kind", "problem")}
    return rules


def rule_group(cwes: list[int]) -> str | None:
    for g, v in GROUPS.items():
        if set(cwes) & set(v["rule_cwes"]):
            return g
    return None


def uri_to_path(uri: str, root: Path) -> Path:
    if uri.startswith("file:"):
        return Path(unquote(urlparse(uri).path))
    return root / unquote(uri)


def loc_of(location: dict) -> tuple[str, int, int]:
    pl = location["physicalLocation"]
    reg = pl.get("region", {})
    start = int(reg.get("startLine", 0))
    return pl["artifactLocation"]["uri"], start, int(reg.get("endLine", start))


# ----------------------------------------------------------------------------- Juliet
def parse_testcase(filename: str) -> dict | None:
    m = FILE_RE.match(filename)
    if not m:
        return None
    prefix, name, fv, flow, _part, _ext = m.groups()
    return {"prefix": prefix,
            "testcase_id": f"{prefix}_{name}__{fv}_{flow}",
            "functional_variant": fv,
            "flow_variant": int(flow)}


def label_from_function(name: str) -> int | None:
    n = name.lower()
    if "bad" in n and "good" not in n:
        return 1
    if "good" in n:
        return 0
    return None


# ----------------------------------------------------------------------------- an danh
class Anonymizer:
    """Doi ten nhat quan trong 1 canh bao: cung ten goc -> cung ten moi (fn_1, fn_2, ...)."""

    def __init__(self):
        self.map: dict[str, str] = {}

    def __call__(self, code: str) -> str:
        def repl(m):
            tok = m.group(0)
            if not LEAK_RE.search(tok):
                return tok
            if tok not in self.map:
                self.map[tok] = f"fn_{len(self.map) + 1}"
            return self.map[tok]
        return IDENT_RE.sub(repl, code)


class FileCache:
    def __init__(self):
        self._lines: dict[Path, list[str]] = {}

    def stripped_lines(self, path: Path) -> list[str]:
        if path not in self._lines:
            text = path.read_text(errors="replace")
            self._lines[path] = strip_comments(text, path.suffix.lower()).split("\n")
        return self._lines[path]


# ----------------------------------------------------------------------------- main logic
def convert(sarif_path: Path, root: Path, source: str = "juliet-1.3"):
    sarif = json.loads(sarif_path.read_text())
    cache = FileCache()
    records, excluded, seen = [], [], set()

    for run in sarif.get("runs", []):
        rules = collect_rules(run)
        for res in run.get("results", []):
            rid = res.get("ruleId") or res.get("rule", {}).get("id")
            rinfo = rules.get(rid, {"cwes": [], "kind": "problem"})
            rgroup = rule_group(rinfo["cwes"])
            if rgroup is None:                       # luat ngoai 3 nhom -> bo qua, khong ghi
                continue
            uri, line, end_line = loc_of(res["locations"][0])
            row = {"file": uri, "line": line, "rule_id": rid}

            key = (uri, line, rid)
            if key in seen:
                excluded.append({**row, "reason": "duplicate"}); continue
            seen.add(key)

            path = uri_to_path(uri, root)
            if "testcasesupport" in uri:
                excluded.append({**row, "reason": "support_file"}); continue
            tc = parse_testcase(path.name)
            if tc is None:
                excluded.append({**row, "reason": "no_testcase_match"}); continue
            tc_group = PREFIX_TO_GROUP.get(tc["prefix"])
            if tc_group != rgroup:
                excluded.append({**row, "reason": "off_target"}); continue
            if not path.exists():
                excluded.append({**row, "reason": "file_missing"}); continue

            fn = find_enclosing_function(str(path), line)
            if fn is None:
                excluded.append({**row, "reason": "no_function"}); continue
            fname, fstart, _fend, fcode = fn
            label = label_from_function(fname)
            if label is None:
                excluded.append({**row, "reason": "helper_function"}); continue

            anon = Anonymizer()
            code_lines = anon(strip_comments(fcode, path.suffix.lower())).split("\n")
            idx = line - fstart
            if 0 <= idx < len(code_lines):
                code_lines[idx] = code_lines[idx].rstrip() + ALERT_MARK
            function_code = "\n".join(l.rstrip() for l in code_lines)

            steps = []
            flows = res.get("codeFlows") or []
            if flows:
                for tl in flows[0]["threadFlows"][0]["locations"]:
                    suri, sline, _ = loc_of(tl["location"])
                    spath = uri_to_path(suri, root)
                    code = ""
                    if spath.exists():
                        lines = cache.stripped_lines(spath)
                        if 1 <= sline <= len(lines):
                            code = anon(lines[sline - 1]).strip()
                    steps.append({"file": Path(suri).name if "testcases" in suri else suri,
                                  "line": sline, "code": code})
                steps = [{**s, "file": anon(s["file"])} for s in steps]

            records.append({
                "schema_version": "1.0",
                "alert_id": None,                     # gan sau khi sap xep
                "source": source,
                "project": "juliet",
                "testcase_id": tc["testcase_id"],
                "cwe_group": tc_group,
                "functional_variant": tc["functional_variant"],
                "flow_variant": tc["flow_variant"],
                "rule_id": rid,
                "rule_kind": rinfo["kind"] if rinfo["kind"] in ("problem", "path-problem") else "problem",
                "rule_cwes": [f"CWE-{c}" for c in rinfo["cwes"]],
                "message": anon(res.get("message", {}).get("text", "")),
                "location": {"file": uri, "start_line": line, "end_line": end_line},
                "function_name_raw": fname,
                "function_start_line": fstart,
                "function_code": function_code,
                "dataflow_path": steps,
                "label": label,
                "label_source": "juliet-function-name",
                "manual_check": None,
                "split": "train",                     # se ghi de boi data/split.py
            })

    order = list(GROUPS)
    records.sort(key=lambda r: (order.index(r["cwe_group"]), r["location"]["file"],
                                r["location"]["start_line"], r["rule_id"]))
    counters = Counter()
    for r in records:
        short = GROUPS[r["cwe_group"]]["short"]
        counters[short] += 1
        r["alert_id"] = f"{short}-{counters[short]:06d}"
    return records, excluded


def leak_check(records: list[dict]) -> list[str]:
    bad = []
    for r in records:
        texts = [r["function_code"], r["message"]] + [s["code"] for s in r["dataflow_path"]]
        if any(LEAK_RE.search(t) for t in texts):
            bad.append(r["alert_id"])
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sarif", required=True, type=Path)
    ap.add_argument("--juliet-root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--excluded", type=Path, default=None)
    ap.add_argument("--no-validate", action="store_true")
    a = ap.parse_args(argv)

    records, excluded = convert(a.sarif, a.juliet_root.expanduser())
    a.out.parent.mkdir(parents=True, exist_ok=True)
    with a.out.open("w") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    exc_path = a.excluded or a.out.with_name("excluded.csv")
    with exc_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["file", "line", "rule_id", "reason"])
        w.writeheader(); w.writerows(excluded)

    if not a.no_validate:
        import jsonschema
        schema = json.loads((REPO / "schema/alert.schema.json").read_text())
        for r in records:
            jsonschema.validate(r, schema)

    leaks = leak_check(records)
    by = Counter((r["cwe_group"], r["label"]) for r in records)
    print(f"Da ghi {len(records)} canh bao -> {a.out}")
    for g in GROUPS:
        print(f"  {g:8s} that(1)={by[(g, 1)]:6d}  sai(0)={by[(g, 0)]:6d}")
    print(f"Bi loai: {len(excluded)} -> {exc_path}  {dict(Counter(e['reason'] for e in excluded))}")
    print(f"Kiem tra lo nhan: {'OK' if not leaks else f'CON {len(leaks)} canh bao lo nhan, vd {leaks[:5]}'}")
    return 0 if not leaks else 1


if __name__ == "__main__":
    sys.exit(main())
