"""Demo Gradio 3 tab cho bao cao.

  # laptop, khong GPU (dung ket qua da luu trong runs/ + results/):
  python -m demo.app
  # Colab co GPU, mo hinh that + link chia se:
  BACKEND=real ADAPTER=<thu muc adapter D> python -m demo.app --share

Tab 1 "Canh bao co san": canh bao tap TEST, nhan that, diem cua tung cau hinh da luu, quyet dinh o nguong conformal.
Tab 2 "Dan ma C"     : Flawfinder quet truc tiep, SLM cham diem tung canh bao (mock: diem gia).
Tab 3 "Ket qua tong" : results/summary.md + bieu do trong results/figures/.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import random
from pathlib import Path

import gradio as gr

ROOT = Path(__file__).resolve().parent.parent
BACKEND = os.environ.get("BACKEND", "mock")
if BACKEND == "real":
    from demo import real_backend as backend
else:
    from demo import mock_backend as backend

GROUPS = ["CWE-78", "CWE-134", "CWE-121", "CWE-122"]
EXAMPLE = r'''#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void greet(const char *name) {
    char buf[16];
    strcpy(buf, name);              /* name do nguoi dung nhap, khong gioi han do dai */
    printf("Hello %s\n", buf);
}

void log_msg(const char *msg) {
    printf(msg);                    /* chuoi dinh dang lay tu ben ngoai */
}

void safe_copy(void) {
    char dst[32];
    strcpy(dst, "constant string"); /* hang so, ngan hon dst */
    printf("%s\n", dst);
}

int main(int argc, char **argv) {
    if (argc > 1) { greet(argv[1]); log_msg(argv[1]); }
    safe_copy();
    char *cmd = getenv("USER_CMD");
    if (cmd) system(cmd);
    return 0;
}
'''


# ----------------------------------------------------------------------------- du lieu
def load_alerts():
    p = ROOT / "data/processed/test.jsonl"
    return [json.loads(l) for l in p.open()] if p.exists() else []


def load_runs():
    """{run_id: {"config", "scores": {alert_id: score}}} tu runs/*.jsonl (bo pilot)."""
    out = {}
    for p in sorted((ROOT / "runs").glob("*.jsonl")):
        if "pilot" in p.stem:
            continue
        cfg, sc = None, {}
        for l in p.open():
            if not l.strip().endswith("}"):
                continue
            r = json.loads(l)
            cfg = r.get("config", cfg)
            sc[r["alert_id"]] = r.get("score")
        out[p.stem] = {"config": cfg, "scores": sc}
    return out


def load_taus():
    """{(run_id, tool): tau conformal alpha=0.05} tu results/summary.csv."""
    p = ROOT / "results/summary.csv"
    out = {}
    if p.exists():
        for r in csv.DictReader(p.open()):
            if r.get("tau_a05"):
                out[(r["run_id"], r["tool"])] = float(r["tau_a05"])
    return out


ALERTS = load_alerts()
BY_ID = {a["alert_id"]: a for a in ALERTS}
RUNS = load_runs()
TAUS = load_taus()
if hasattr(backend, "SAVED"):                  # mock: verify() tra diem da luu cua run dau moi cau hinh
    for info in RUNS.values():
        if info["config"]:
            backend.SAVED.setdefault(info["config"], info["scores"])


def decide(rid, tool, s):
    tau = TAUS.get((rid, tool))
    t = tau if tau is not None else 0.5
    if s is None:
        return t, "GIU (loi xu ly)"
    return t, "GIU" if s >= t else "LOC"


# ----------------------------------------------------------------------------- tab 1
def filter_ids(tool, group, label, d_ok):
    d_run = next((r for r, i in RUNS.items() if i["config"] == "D"), None)
    ids = []
    for a in ALERTS:
        if tool != "Tat ca" and a["tool"] != tool:
            continue
        if group != "Tat ca" and a["cwe_group"] != group:
            continue
        if label != "Tat ca" and a["label"] != (1 if label == "That (1)" else 0):
            continue
        if d_ok != "Tat ca" and d_run:
            s = RUNS[d_run]["scores"].get(a["alert_id"])
            if s is None:
                continue
            _, dec = decide(d_run, a["tool"], s)
            ok = (dec == "GIU") == (a["label"] == 1)
            if (d_ok == "D dung") != ok:
                continue
        ids.append(a["alert_id"])
    return ids


def on_filter(tool, group, label, d_ok):
    ids = filter_ids(tool, group, label, d_ok)
    random.Random(0).shuffle(ids)
    ids = ids[:500]
    return gr.update(choices=ids, value=ids[0] if ids else None), f"{len(ids)} canh bao (hien toi da 500)"


def on_random(tool, group, label, d_ok):
    ids = filter_ids(tool, group, label, d_ok)
    return gr.update(value=random.choice(ids)) if ids else gr.update()


def show_alert(aid):
    a = BY_ID.get(aid)
    if not a:
        return "", "", "", []
    info = (f"**Cong cu:** {a['tool']} · **Luat:** `{a['rule_id']}` · **Nhom:** {a['cwe_group']}  \n"
            f"**Thong diep:** {a['message']}  \n"
            f"**Nhan that (Juliet):** {'THAT (1) - phai giu' if a['label'] == 1 else 'SAI (0) - nen loc'}  \n"
            f"*Ho bien the:* `{a['functional_variant']}` · *code da an danh (khong lo ten good/bad)*")
    path = ("\n".join(f"{i}. dong {s['line']}: `{s['code']}`" for i, s in enumerate(a["dataflow_path"], 1))
            if a.get("dataflow_path") else "_Khong co data-flow path (Flawfinder hoac luat khong theo luong)_")
    rows = [["A (chi cong cu)", "-", "-", "GIU", "dung" if a["label"] == 1 else "sai"]]
    for rid, info_r in RUNS.items():
        s = info_r["scores"].get(aid)
        if aid not in info_r["scores"]:
            continue
        t, dec = decide(rid, a["tool"], s)
        ok = (dec.startswith("GIU")) == (a["label"] == 1)
        rows.append([rid, "-" if s is None else f"{s:.3f}", f"{t:.3f}", dec, "dung" if ok else "sai"])
    return info, a["function_code"], path, rows


def rerun(aid, cfg):
    a = BY_ID.get(aid)
    if not a:
        return ""
    r = backend.verify(a, cfg)
    rid = next((k for k, i in RUNS.items() if i["config"] == cfg), None)
    t, dec = decide(rid, a["tool"], r["score"])
    return (f"**{cfg} (cham truc tiep)** → score = **{r['score']:.3f}**, nguong tau_c = {t:.3f} → **{dec}** · "
            f"{r['latency_ms'] / 1000:.1f} s · nguon: {r['source']}  \n"
            f"_Diem co the lech nhe so voi bang 'Ket qua da luu' (bang luu diem cua lan chay dung cho paper)._")


# ----------------------------------------------------------------------------- tab 2
def on_scan(code):
    alerts = backend.scan_code(code)
    d_run = next((r for r, i in RUNS.items() if i["config"] == "D"), None)
    rows, funcs = [], {}
    with_b = getattr(backend, "fast", lambda: True)()     # CPU: bo B de nhanh gap doi
    for a in alerts:
        rb = backend.verify(a, "B") if with_b else {"score": float("nan")}
        rd = backend.verify(a, "D")
        tau = TAUS.get((d_run, "flawfinder"), 0.5) if d_run else 0.5
        rows.append([a["location"]["start_line"], a["cwe_group"], a["rule_id"], a["message"][:90],
                     ("-" if rb["score"] != rb["score"] else f"{rb['score']:.3f}"), f"{rd['score']:.3f}", f"{tau:.3f}",
                     "GIU (nghi la loi that)" if rd["score"] >= tau else "LOC (nghi la bao sai)"])
        funcs[str(a["location"]["start_line"])] = a["function_code"]
    note = (f"{len(alerts)} canh bao Flawfinder thuoc 4 nhom CWE cua de tai. Backend: **{BACKEND}**"
            + (" — diem la GIA, chi de minh hoa giao dien. Chay `BACKEND=real` tren GPU de co diem that."
               if BACKEND != "real" else ""))
    return rows, note


# ----------------------------------------------------------------------------- tab 3
def summary_md():
    p = ROOT / "results/summary.md"
    return p.read_text() if p.exists() else "_Chua co results/summary.md — chay `python -m eval.evaluate`._"


def figures():
    d = ROOT / "results/figures"
    return [str(p) for p in sorted(d.glob("*.png"))] if d.exists() else []


def build():
    with gr.Blocks(title="SLM + SAST: loc canh bao sai") as app:
        gr.Markdown("## Loc canh bao phan tich tinh (CodeQL, Flawfinder) bang SLM Qwen2.5-Coder-1.5B\n"
                    f"Tap test Juliet: {len(ALERTS)} canh bao · Run da luu: {', '.join(RUNS) or 'chua co'} · "
                    f"Backend: **{BACKEND}**")
        with gr.Tab("1. Canh bao co san"):
            with gr.Row():
                f_tool = gr.Dropdown(["Tat ca", "codeql", "flawfinder"], value="Tat ca", label="Cong cu")
                f_grp = gr.Dropdown(["Tat ca"] + GROUPS, value="Tat ca", label="Nhom CWE")
                f_lab = gr.Dropdown(["Tat ca", "That (1)", "Sai (0)"], value="Tat ca", label="Nhan that")
                f_ok = gr.Dropdown(["Tat ca", "D dung", "D sai"], value="Tat ca", label="Ket qua cua D")
            with gr.Row():
                sel = gr.Dropdown([], label="alert_id (chon hoac go id roi Enter)", scale=3, allow_custom_value=True)
                n_lbl = gr.Markdown()
                b_rand = gr.Button("Ngau nhien", scale=1)
            info = gr.Markdown()
            with gr.Row():
                code = gr.Code(language="c", label="Ham chua canh bao (dong canh bao co /* ALERT */)", scale=3)
                with gr.Column(scale=2):
                    path = gr.Markdown(label="Data-flow path")
                    table = gr.Dataframe(headers=["Cau hinh / run", "score", "nguong tau_c", "quyet dinh",
                                                  "so voi nhan"], label="Ket qua da luu", interactive=False)
                    with gr.Row():
                        cfg = gr.Radio(["B", "D"], value="D", label="Chay lai mo hinh")
                        b_run = gr.Button("Chay")
                    out_run = gr.Markdown()
            for c in (f_tool, f_grp, f_lab, f_ok):
                c.change(on_filter, [f_tool, f_grp, f_lab, f_ok], [sel, n_lbl])
            b_rand.click(on_random, [f_tool, f_grp, f_lab, f_ok], sel)
            sel.change(show_alert, sel, [info, code, path, table])
            b_run.click(rerun, [sel, cfg], out_run)
            app.load(on_filter, [f_tool, f_grp, f_lab, f_ok], [sel, n_lbl])
        with gr.Tab("2. Dan ma C"):
            src = gr.Code(value=EXAMPLE, language="c", label="Ma C", interactive=True)
            b_scan = gr.Button("Quet (Flawfinder) + xac minh (SLM)", variant="primary")
            note = gr.Markdown()
            res = gr.Dataframe(headers=["dong", "CWE", "luat", "thong diep", "score B", "score D", "tau_c",
                                        "quyet dinh (D)"], interactive=False, wrap=True)
            b_scan.click(on_scan, src, [res, note])
        with gr.Tab("3. Ket qua tong"):
            gr.Markdown(summary_md())
            gr.Gallery(figures(), columns=2, height="auto", label="Bieu do")
    return app


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--share", action="store_true", help="tao link cong khai (Colab)")
    ap.add_argument("--port", type=int, default=7860)
    a = ap.parse_args()
    build().launch(share=a.share, server_port=a.port)


if __name__ == "__main__":
    main()
