"""Sinh DU DOAN GIA cho canh bao that (val + test) de thu eval truoc khi co ket qua mo hinh.

  python -m eval.make_fake_data --alerts-dir data/processed --out-dir runs_fake
  python -m eval.evaluate --runs-dir runs_fake --out results_fake

Diem score ~ Beta tuy nhan (canh bao that diem cao hon). Run "FAKE-B" yeu hon "FAKE-D".
Ten file co tien to FAKE- de khong bao gio lan voi ket qua that (va KHONG commit runs_fake/).
"""
import argparse
import json
from pathlib import Path

import numpy as np

SPEC = {"FAKE-B": ("B", (3.0, 2.0), (2.0, 3.0)),        # (cau hinh, Beta that, Beta sai)
        "FAKE-D": ("D", (6.0, 1.5), (1.5, 5.0))}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts-dir", type=Path, default=Path("data/processed"))
    ap.add_argument("--out-dir", type=Path, default=Path("runs_fake"))
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args(argv)
    rows = [json.loads(l) for s in ("val", "test") for l in (a.alerts_dir / f"{s}.jsonl").open()]
    rng = np.random.default_rng(a.seed)
    a.out_dir.mkdir(parents=True, exist_ok=True)
    for rid, (cfg, bt, bf) in SPEC.items():
        with (a.out_dir / f"{rid}.jsonl").open("w") as f:
            for r in rows:
                s = float(rng.beta(*(bt if r["label"] == 1 else bf)))
                f.write(json.dumps({"schema_version": "1.0", "alert_id": r["alert_id"], "config": cfg,
                                    "run_id": rid, "seed": 0, "split": r["split"], "pred": int(s >= 0.5),
                                    "score": round(s, 6), "parse_ok": True, "latency_ms": 50.0,
                                    "vram_peak_gb": 3.1, "raw_output": "REAL" if s >= 0.5 else "FALSE"}) + "\n")
        print(f"{rid}: {len(rows)} du doan -> {a.out_dir / (rid + '.jsonl')}")


if __name__ == "__main__":
    main()
