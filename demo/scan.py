"""Quet 1 doan ma C bang Flawfinder (nhanh, khong can build) va dung alert dict dung schema cho SLM.

CodeQL can tao database (vai phut) nen demo truc tiep chi dung Flawfinder; canh bao CodeQL
co san xem o tab "Canh bao co san".
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from data.sarif_to_alerts import collect_rules, rule_groups

EXCLUDE_RULES = {"FF1013"}      # giong du lieu train (configs/cwe_groups.json)


def _run_flawfinder(path: Path) -> dict:
    exe = shutil.which("flawfinder")
    cmd = [exe] if exe else [sys.executable, "-m", "flawfinder"]
    out = subprocess.run(cmd + ["--sarif", "--minlevel=0", str(path)], capture_output=True, text=True,
                         timeout=60)
    return json.loads(out.stdout)


def _enclosing(path: Path, line: int, code_lines: list[str]):
    try:
        from data.find_function import find_enclosing_function
        r = find_enclosing_function(str(path), line)
        if r:
            return r                 # (ten, dong_dau, dong_cuoi, code)
    except Exception:                # khong co tree-sitter -> lay ca doan ma
        pass
    return ("<code>", 1, len(code_lines), "\n".join(code_lines))


def scan_code(c_code: str) -> list[dict]:
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "input.c"
        path.write_text(c_code)
        sarif = _run_flawfinder(path)
        code_lines = c_code.split("\n")
        alerts = []
        for run in sarif.get("runs", []):
            rules = collect_rules(run)
            for i, res in enumerate(run.get("results", [])):
                rid = res.get("ruleId", "")
                if rid in EXCLUDE_RULES:
                    continue
                groups = rule_groups(rules.get(rid, {}).get("cwes", []))
                if not groups:
                    continue
                if {"CWE-121", "CWE-122"} & groups:
                    heap = re.search(r"\b(malloc|calloc|realloc|new)\b", c_code)
                    group = "CWE-122" if heap else "CWE-121"
                else:
                    group = sorted(groups)[0]
                line = res["locations"][0]["physicalLocation"]["region"]["startLine"]
                name, fstart, _, fcode = _enclosing(path, line, code_lines)
                flines = fcode.split("\n")
                k = line - fstart
                if 0 <= k < len(flines):
                    flines[k] = flines[k] + " /* ALERT */"
                alerts.append({
                    "alert_id": f"live-{i:03d}", "tool": "flawfinder", "cwe_group": group,
                    "rule_id": rid, "rule_kind": "problem",
                    "message": res.get("message", {}).get("text", ""),
                    "location": {"file": "input.c", "start_line": line, "end_line": line},
                    "function_name_raw": name, "function_start_line": fstart,
                    "function_code": "\n".join(flines), "dataflow_path": [], "label": None,
                })
        return alerts
