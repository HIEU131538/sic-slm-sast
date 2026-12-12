"""Tinh ket qua A/B/Bnp/D tren Juliet test (v1.2): theo cong cu, theo CWE, nguong conformal, bootstrap.

  python -m eval.evaluate --alerts-dir data/processed --runs-dir runs --out results

Dau vao : data/processed/{val,test}.jsonl (dap an) + runs/<run_id>.jsonl (+ .meta.json) cua infer.py.
          Bo qua run co "pilot" trong ten. Cau hinh A (chi cong cu) tu tao: giu moi canh bao.
Dau ra  : results/summary.csv     (moi run x cong cu: metric o tau=0.5 va o nguong conformal)
          results/per_cwe.csv     (run x cong cu x nhom CWE)
          results/mcnemar.csv     (B so voi Bnp/D, tren canh bao chung)
          results/summary.md      (bang doc nhanh, dung cho slide)
          results/figures/*.png   (fprr_conformal, per_cwe_fprr, score_hist_<run>)
Quy tac : eval/metrics.py + docs/CAP_NHAT_BAN2_v1.2.md (C2-C6). Nguong CHI chon tren val, ap len test.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path

import numpy as np

from data.split import family
from eval.metrics import (bootstrap_ci, compute, conformal_tau, fmt3, fmt_pct, mcnemar_exact,
                          to_pred)

TOOLS = ("codeql", "flawfinder")
GROUPS = ("CWE-78", "CWE-134", "CWE-121", "CWE-122")
ALPHAS = (0.05, 0.10)


def load_alerts(d: Path) -> dict:
    out = {}
    for s in ("val", "test"):
        for l in (d / f"{s}.jsonl").open():
            a = json.loads(l)
            out[a["alert_id"]] = {"id": a["alert_id"], "split": a["split"], "tool": a.get("tool", "codeql"),
                                  "group": a["cwe_group"], "label": a["label"],
                                  "fam": "|".join(family(a["cwe_group"], a["functional_variant"]))}
    return out


def load_runs(d: Path, alerts: dict) -> dict:
    """{run_id: {"config":..., "rows": [alert + score/parse_ok]}}"""
    runs = {}
    for p in sorted(d.glob("*.jsonl")):
        if "pilot" in p.stem:
            continue
        rows, cfg = [], None
        for l in p.open():
            if not l.strip().endswith("}"):
                continue
            r = json.loads(l)
            a = alerts.get(r["alert_id"])
            if a is None:
                continue
            cfg = r.get("config", cfg)
            rows.append({**a, "score": r.get("score"), "parse_ok": r.get("parse_ok", True),
                         "lat": r.get("latency_ms"), "vram": r.get("vram_peak_gb")})
        if rows:
            runs[p.stem] = {"config": cfg or p.stem.split("-")[0], "rows": rows}
    test = [a for a in alerts.values() if a["split"] in ("val", "test")]
    runs["A"] = {"config": "A", "rows": [{**a, "score": 1.0, "parse_ok": True} for a in test]}
    return runs


def taus_from_val(rows) -> dict:
    """Nguong conformal cho tung cong cu, tu diem cua canh bao THAT tren val."""
    out = {}
    for t in TOOLS:
        pos = [r["score"] for r in rows if r["split"] == "val" and r["tool"] == t and r["label"] == 1
               and r["score"] is not None and r["parse_ok"]]
        for al in ALPHAS:
            out[(t, al)] = conformal_tau(pos, al) if pos else None
    return out


def preds(rows, tau_by_tool: dict | None, tau: float = 0.5):
    """pred cho tung dong; tau_by_tool[tool] (nguong conformal) neu co, nguoc lai tau co dinh."""
    out = np.empty(len(rows), dtype=int)
    for i, r in enumerate(rows):
        t = tau if tau_by_tool is None else tau_by_tool.get(r["tool"])
        if t is None:                    # cong cu khong co nguong (khong co val) -> giu
            out[i] = 1
        else:
            out[i] = to_pred([r["score"]], [r["parse_ok"]], t)[0]
    return out


def block(rows, tau_by_tool, n_boot, with_ci=True):
    """Metric tren 1 tap con test: tau=0.5 va conformal (alpha chinh 0.05, phu 0.10)."""
    y = np.array([r["label"] for r in rows]); s = [r["score"] for r in rows]
    fam = [r["fam"] for r in rows]
    out = {}
    p05 = preds(rows, None, 0.5)
    m = compute(y, p05, s)
    out.update({k: m[k] for k in ("n", "tp", "fp", "tn", "fn", "recall", "precision", "f1", "fprr",
                                  "missed", "mcc", "auprc", "auroc")})
    out["n_real"] = int(y.sum()); out["n_false"] = int((1 - y).sum())
    out["parse_fail"] = sum(1 for r in rows if not r["parse_ok"] or r["score"] is None)
    pc = {}
    for al in ALPHAS:
        tt = {t: tau_by_tool.get((t, al)) for t in TOOLS}
        pc[al] = preds(rows, tt)
        mc = compute(y, pc[al])
        tag = f"a{int(al * 100):02d}"
        out[f"recall_{tag}"] = mc["recall"]; out[f"fprr_{tag}"] = mc["fprr"]
        out[f"precision_{tag}"] = mc["precision"]; out[f"missed_{tag}"] = mc["missed"]
    if with_ci:
        for name, pr in (("05", p05), ("a05", pc[0.05])):
            for met in ("recall", "fprr"):
                lo, hi = bootstrap_ci(fam, lambda idx, pr=pr, met=met: compute(y[idx], pr[idx])[met],
                                      n_boot=n_boot)
                out[f"{met}_{name}_ci_lo"] = lo; out[f"{met}_{name}_ci_hi"] = hi
    return out, p05, pc[0.05]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--alerts-dir", type=Path, default=Path("data/processed"))
    ap.add_argument("--runs-dir", type=Path, default=Path("runs"))
    ap.add_argument("--out", type=Path, default=Path("results"))
    ap.add_argument("--n-boot", type=int, default=1000)
    ap.add_argument("--no-figures", action="store_true")
    ap.add_argument("--paper", type=Path, default=Path("paper"),
                    help="ghi paper/generated/results.tex + table_per_cwe.tex (bo qua neu thu muc khong co)")
    a = ap.parse_args(argv)

    alerts = load_alerts(a.alerts_dir)
    runs = load_runs(a.runs_dir, alerts)
    a.out.mkdir(parents=True, exist_ok=True)
    order = sorted(runs, key=lambda k: ("A B Bnp D D-nostatic".split().index(runs[k]["config"])
                                        if runs[k]["config"] in ("A", "B", "Bnp", "D", "D-nostatic") else 9, k))
    summary, per_cwe, keep05 = [], [], {}
    taus_all = {}
    for rid in order:
        cfg = runs[rid]["config"]; rows = runs[rid]["rows"]
        taus = taus_from_val(rows) if cfg != "A" else {(t, al): 0.0 for t in TOOLS for al in ALPHAS}
        taus_all[rid] = taus
        test = [r for r in rows if r["split"] == "test"]
        for tool in ("all",) + TOOLS:
            sub = test if tool == "all" else [r for r in test if r["tool"] == tool]
            if not sub or (tool == "all" and len({r["tool"] for r in sub}) < 2):
                continue
            m, p05, pc05 = block(sub, taus, a.n_boot, with_ci=cfg != "A")
            # McNemar so sanh o nguong conformal (alpha=0.05): o tau=0.5 mo hinh zero-shot
            # thuong tra loi mot lop nen so sanh khong co nghia
            keep05[(rid, tool)] = {r["id"]: (int(p) == r["label"]) for r, p in zip(sub, pc05)}
            row = {"run_id": rid, "config": cfg, "tool": tool,
                   "tau_a05": taus.get((tool, 0.05)) if tool != "all" else None,
                   "tau_a10": taus.get((tool, 0.10)) if tool != "all" else None, **m}
            # recall tren CHINH val o nguong conformal: kiem tra do phu tren tap hieu chinh vs test
            vsub = [r for r in rows if r["split"] == "val" and (tool == "all" or r["tool"] == tool)]
            if vsub and cfg != "A":
                yv = np.array([r["label"] for r in vsub])
                pv = preds(vsub, {t: taus.get((t, 0.05)) for t in TOOLS})
                row["recall_a05_val"] = compute(yv, pv)["recall"]
            summary.append(row)
            for g in GROUPS:
                sg = [r for r in sub if r["group"] == g]
                if not sg or tool == "all":
                    continue
                mg, _, _ = block(sg, taus, a.n_boot, with_ci=False)
                per_cwe.append({"run_id": rid, "config": cfg, "tool": tool, "cwe_group": g, **mg})

    def write_csv(path, rows):
        if not rows:
            return
        cols = list(dict.fromkeys(k for r in rows for k in r))
        with path.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({k: ("" if isinstance(v, float) and math.isnan(v) else v) for k, v in r.items()})

    write_csv(a.out / "summary.csv", summary)
    write_csv(a.out / "per_cwe.csv", per_cwe)

    # McNemar (o nguong conformal a=0.05): B so voi moi run khac (khong phai A), tren canh bao chung
    mc = []
    b_runs = [r for r in order if runs[r]["config"] == "B"]
    for b in b_runs:
        for other in order:
            if other in (b, "A") or runs[other]["config"] == "B":
                continue
            for tool in ("all",) + TOOLS:
                kb, ko = keep05.get((b, tool)), keep05.get((other, tool))
                if not kb or not ko:
                    continue
                common = sorted(set(kb) & set(ko))
                if not common:
                    continue
                p = mcnemar_exact([kb[i] for i in common], [ko[i] for i in common])
                mc.append({"a": b, "b": other, "tool": tool, "n": len(common), "p_value": p})
    write_csv(a.out / "mcnemar.csv", mc)

    # bang doc nhanh
    lines = ["# Ket qua tren Juliet test (tu dong sinh boi eval/evaluate.py)", "",
             "Recall/FPRR o tau=0.5 va o nguong conformal (alpha=0.05, chon tren val, theo tung cong cu). "
             "CI 95%: bootstrap theo ho bien the.", ""]
    for tool in ("codeql", "flawfinder", "all"):
        rs = [r for r in summary if r["tool"] == tool]
        if not rs:
            continue
        lines += [f"## {tool}", "",
                  "| Run | n (that/sai) | Recall@0.5 | FPRR@0.5 | AUPRC | AUROC | tau(a=.05) | Recall@tau | FPRR@tau [CI] | Bo sot@tau |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for r in rs:
            ci = (f" [{fmt_pct(r.get('fprr_a05_ci_lo'))}, {fmt_pct(r.get('fprr_a05_ci_hi'))}]"
                  if r.get("fprr_a05_ci_lo") is not None else "")
            tau = "--" if r["tau_a05"] is None else f"{r['tau_a05']:.3f}"
            lines.append(f"| {r['run_id']} | {r['n']} ({r['n_real']}/{r['n_false']}) | {fmt_pct(r['recall'])} | "
                         f"{fmt_pct(r['fprr'])} | {fmt3(r['auprc'])} | {fmt3(r['auroc'])} | {tau} | {fmt_pct(r['recall_a05'])} | "
                         f"{fmt_pct(r['fprr_a05'])}{ci} | {r['missed_a05']} |")
        lines.append("")
    if per_cwe:
        lines += ["## Theo CWE (FPRR@tau conformal a=0.05 / Recall@tau)", "",
                  "| Run | Cong cu | " + " | ".join(GROUPS) + " |", "|---|---|" + "---|" * len(GROUPS)]
        for rid in order:
            for tool in TOOLS:
                cells = []
                for g in GROUPS:
                    x = [r for r in per_cwe if r["run_id"] == rid and r["tool"] == tool and r["cwe_group"] == g]
                    cells.append(f"{fmt_pct(x[0]['fprr_a05'])} / {fmt_pct(x[0]['recall_a05'])}" if x else "")
                if any(cells):
                    lines.append(f"| {rid} | {tool} | " + " | ".join(cells) + " |")
        lines.append("")
    if mc:
        lines += ["## McNemar (nguong conformal alpha=0.05, dung/sai tung canh bao)", "", "| A | B | Cong cu | n | p |", "|---|---|---|---|---|"]
        lines += [f"| {m['a']} | {m['b']} | {m['tool']} | {m['n']} | "
                  f"{'<0.001' if m['p_value'] < 0.001 else format(m['p_value'], '.3f')} |" for m in mc]
    (a.out / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))

    if not a.no_figures:
        figures(a.out / "figures", summary, per_cwe, runs, order)
    if a.paper and (a.paper / "generated").is_dir():
        write_latex(a.paper, summary, per_cwe, mc, runs)
        print(f"-> {a.paper}/generated/results.tex, table_per_cwe.tex")
    print(f"\n-> {a.out}/summary.csv, per_cwe.csv, mcnemar.csv, summary.md, figures/")


CFG_MACRO = {"A": "A", "B": "B", "Bnp": "Bnp", "D": "D", "D-nostatic": "Dns"}
TOOL_MACRO = {"all": "", "codeql": "Cq", "flawfinder": "Ff"}
CFG_TEX = {"A": r"\CfgA", "B": r"\CfgB", "Bnp": r"\CfgBnp", "D": r"\CfgD"}


def _mean(rs, k):
    v = [r[k] for r in rs if r.get(k) is not None and not (isinstance(r[k], float) and math.isnan(r[k]))]
    return sum(v) / len(v) if v else float("nan")


def _prel(p: float) -> str:
    """gia tri p kem dau quan he, dung trong toan: $p\\McNemarBD$ -> p<0.001 hoac p=0.005"""
    return "<0.001" if p < 0.001 else f"={p:.3f}"


def write_latex(paper: Path, summary, per_cwe, mc, runs):
    """paper/generated/results.tex (ten macro cu = 'all' + ban theo cong cu Cq/Ff) va table_per_cwe.tex.
    Nhieu run cung cau hinh (vd D 3 seed) -> lay trung binh; CI lay cua run dau (ghi chu trong file)."""
    pct, f3, intg = fmt_pct, fmt3, (lambda v: "--" if v is None or (isinstance(v, float) and math.isnan(v))
                                    else str(int(round(v))))
    L = ["% FILE TU DONG SINH boi eval/evaluate.py. KHONG SUA TAY.",
         "% Recalltau/FPRRtau = nguong conformal theo lop (alpha=0.05, chon tren val, theo tung cong cu)."]
    for cfg in ("A", "B", "Bnp", "D", "D-nostatic"):
        for tool, tm in TOOL_MACRO.items():
            rs = [r for r in summary if r["config"] == cfg and r["tool"] == tool]
            pre = f"Res{CFG_MACRO[cfg]}{tm}"
            vals = {"Recall": pct(_mean(rs, "recall")), "Prec": pct(_mean(rs, "precision")),
                    "FOne": pct(_mean(rs, "f1")), "FPRR": pct(_mean(rs, "fprr")),
                    "Missed": intg(_mean(rs, "missed")), "MCC": f3(_mean(rs, "mcc")),
                    "AUPRC": f3(_mean(rs, "auprc")),   # voi A = ty le canh bao that (muc nen)
                    "AUROC": f3(_mean(rs, "auroc")) if cfg != "A" else "--",
                    "Recalltau": pct(_mean(rs, "recall_a05")) if cfg != "A" else "--",
                    "FPRRtau": pct(_mean(rs, "fprr_a05")) if cfg != "A" else "--",
                    "Missedtau": intg(_mean(rs, "missed_a05")) if cfg != "A" else "--",
                    "RecalltauVal": pct(_mean(rs, "recall_a05_val")) if cfg != "A" else "--"}
            for met, key in (("RecallCI", "recall_05"), ("FPRRCI", "fprr_05"),
                             ("RecalltauCI", "recall_a05"), ("FPRRtauCI", "fprr_a05")):
                r0 = rs[0] if rs else {}
                lo, hi = r0.get(f"{key}_ci_lo"), r0.get(f"{key}_ci_hi")
                vals[met] = ("" if lo is None or (isinstance(lo, float) and math.isnan(lo))
                             else f"{{\\scriptsize[{pct(lo)}, {pct(hi)}]}}")
            run_ids = [r["run_id"] for r in rs]
            rows_all = [x for rid in run_ids for x in runs[rid]["rows"] if x["split"] == "test"
                        and (tool == "all" or x["tool"] == tool)]
            lat = [x["lat"] for x in rows_all if x.get("lat") is not None]
            vr = [x["vram"] for x in rows_all if x.get("vram") is not None]
            vals["Lat"] = str(int(round(sum(lat) / len(lat)))) if lat and cfg != "A" else "--"
            vals["VRAM"] = f"{max(vr):.1f}" if vr and cfg != "A" else "--"
            for met, v in vals.items():
                L.append(f"\\newcommand{{\\{pre}{met}}}{{{v}}}")
    for tool, tm in TOOL_MACRO.items():
        rs = [r for r in summary if r["config"] == "A" and r["tool"] == tool]
        r0 = rs[0] if rs else {}
        L.append(f"\\newcommand{{\\NumTest{tm}}}{{{r0.get('n', '--')}}}")
        L.append(f"\\newcommand{{\\NumTest{tm}Real}}{{{r0.get('n_real', '--')}}}")
        L.append(f"\\newcommand{{\\NumTest{tm}False}}{{{r0.get('n_false', '--')}}}")
    bd = [m for m in mc if runs[m["a"]]["config"] == "B" and runs[m["b"]]["config"] == "D" and m["tool"] == "all"]
    pmax = max((m["p_value"] for m in bd), default=None)
    L.append("\\newcommand{\\McNemarBD}{%s}" % ("--" if pmax is None else _prel(pmax)))
    for tool, tm in (("codeql", "Cq"), ("flawfinder", "Ff")):
        x = [m["p_value"] for m in mc if runs[m["a"]]["config"] == "B" and runs[m["b"]]["config"] == "D"
             and m["tool"] == tool]
        L.append("\\newcommand{\\McNemarBD%s}{%s}" % (tm, "--" if not x else _prel(max(x))))
    for tool, tm in (("all", ""), ("codeql", "Cq")):
        x = [m["p_value"] for m in mc if runs[m["a"]]["config"] == "B" and runs[m["b"]]["config"] == "Bnp"
             and m["tool"] == tool]
        L.append("\\newcommand{\\McNemarBBnp%s}{%s}" % (tm, "--" if not x else _prel(max(x))))
    L.append("\\newcommand{\\NumSeeds}{%d}" % len({r["run_id"] for r in summary if r["config"] == "D"}))
    # Big-Vul (Test 2): chua co -> \tbd
    for cfg in ("A", "B", "D"):
        for met in ("Recall", "Prec", "FOne", "FPRR", "Missed", "RecallCI", "FPRRCI"):
            L.append(f"\\newcommand{{\\Res{cfg}{met}Real}}{{\\tbd}}")
    for k in ("NumReal", "NumRealReal", "NumRealFalse", "NumRealProjects"):
        L.append(f"\\newcommand{{\\{k}}}{{\\tbd}}")
    (paper / "generated" / "results.tex").write_text("\n".join(L) + "\n")

    T = ["% FILE TU DONG SINH boi eval/evaluate.py. KHONG SUA TAY.",
         "% CWE & Cong cu & Cau hinh & Recall@0.5 & FPRR@0.5 & Recall@tau & FPRR@tau & Bo sot@tau \\\\"]
    first_g = True
    for g in GROUPS:
        lines_g = []
        for tool in TOOLS:
            for cfg in ("A", "B", "D"):
                rs = [r for r in per_cwe if r["config"] == cfg and r["tool"] == tool and r["cwe_group"] == g]
                if not rs:
                    continue
                tau_cells = ("-- & -- & --" if cfg == "A" else
                             f"{pct(_mean(rs, 'recall_a05'))} & {pct(_mean(rs, 'fprr_a05'))} & {intg(_mean(rs, 'missed_a05'))}")
                lines_g.append((tool, cfg, f"{pct(_mean(rs, 'recall'))} & {pct(_mean(rs, 'fprr'))} & {tau_cells}"))
        if not lines_g:
            continue
        if not first_g:
            T[-1] += r" \midrule"
        first_g = False
        prev_tool = None
        for i, (tool, cfg, cells) in enumerate(lines_g):
            c1 = f"\\cwe{{{g.split('-')[1]}}}" if i == 0 else ""
            c2 = {"codeql": "CQ", "flawfinder": "FF"}[tool] if tool != prev_tool else ""
            prev_tool = tool
            T.append(f"{c1} & {c2} & {CFG_TEX[cfg]} & {cells} \\\\")
    (paper / "generated" / "table_per_cwe.tex").write_text("\n".join(T) + "\n")


def figures(d: Path, summary, per_cwe, runs, order):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    d.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 9})
    runs_m = [r for r in order if r != "A"]
    if runs_m:
        fig, axes = plt.subplots(1, 2, figsize=(7, 2.8), sharey=True)
        for ax, tool in zip(axes, TOOLS):
            rs = [r for r in summary if r["tool"] == tool and r["run_id"] in runs_m]
            x = np.arange(len(rs))
            fp = [100 * r["fprr_a05"] for r in rs]
            lo = [100 * (r["fprr_a05"] - r["fprr_a05_ci_lo"]) for r in rs]
            hi = [100 * (r["fprr_a05_ci_hi"] - r["fprr_a05"]) for r in rs]
            ax.bar(x, fp, yerr=[lo, hi], capsize=3, color="#4C78A8")
            for i, r in enumerate(rs):
                ax.text(i, 2, f"R={100 * r['recall_a05']:.1f}", ha="center", color="white", fontsize=7)
            ax.set_xticks(x, [r["run_id"] for r in rs], rotation=20)
            ax.set_title({"codeql": "CodeQL", "flawfinder": "Flawfinder"}[tool])
        axes[0].set_ylabel("False alarms filtered (%)")
        fig.suptitle("FPRR at conformal threshold (alpha = 0.05); R = recall on test", fontsize=9)
        fig.tight_layout(); fig.savefig(d / "fprr_conformal.png", dpi=200); plt.close(fig)
    if per_cwe:
        fig, ax = plt.subplots(figsize=(7, 2.8))
        keys = [(r, t) for r in runs_m for t in TOOLS]
        w = 0.8 / max(1, len(keys))
        for j, (rid, tool) in enumerate(keys):
            ys = []
            for g in GROUPS:
                x = [r for r in per_cwe if r["run_id"] == rid and r["tool"] == tool and r["cwe_group"] == g]
                v = x[0]["fprr_a05"] if x else float("nan")
                ys.append(100 * v if not math.isnan(v) else 0)
            ax.bar(np.arange(len(GROUPS)) + j * w, ys, w, label=f"{rid}/{tool}")
        ax.set_xticks(np.arange(len(GROUPS)) + 0.4 - w / 2, GROUPS)
        ax.set_ylabel("FPRR (%) at conformal tau"); ax.legend(fontsize=7, ncol=2)
        fig.tight_layout(); fig.savefig(d / "per_cwe_fprr.png", dpi=200); plt.close(fig)
    for rid in runs_m:
        rows = [r for r in runs[rid]["rows"] if r["split"] == "test" and r["score"] is not None]
        fig, axes = plt.subplots(1, 2, figsize=(7, 2.4), sharey=False)
        for ax, tool in zip(axes, TOOLS):
            for lab, col, name in ((1, "#E45756", "real"), (0, "#4C78A8", "false")):
                s = [r["score"] for r in rows if r["tool"] == tool and r["label"] == lab]
                if s:
                    ax.hist(s, bins=40, range=(0, 1), alpha=0.6, color=col, label=f"{name} ({len(s)})")
            ax.set_title(f"{rid} - {tool}"); ax.set_xlabel("score P(REAL)"); ax.legend(fontsize=7)
        fig.tight_layout(); fig.savefig(d / f"score_hist_{rid}.png", dpi=200); plt.close(fig)


if __name__ == "__main__":
    main()
