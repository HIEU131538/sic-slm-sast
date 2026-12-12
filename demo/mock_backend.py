"""Backend GIA cho demo (khong can GPU): verify() tra diem da luu trong runs/ neu co, nguoc lai diem gia.

Giao dien giong demo/real_backend.py:
  verify(alert, config="D") -> {"pred", "score", "verdict", "latency_ms", "source"}
  scan_code(c_code)         -> list[alert dict]   (Flawfinder that, xem demo/scan.py)
"""
from __future__ import annotations

import hashlib

from demo.scan import scan_code  # noqa: F401  (Flawfinder chay that ca khi mock)

SAVED: dict = {}        # app.py nap: {config: {alert_id: score}}


def verify(alert: dict, config: str = "D") -> dict:
    s = SAVED.get(config, {}).get(alert.get("alert_id"))
    source = "ket qua da luu (runs/)"
    if s is None:
        h = int(hashlib.sha1((alert.get("function_code", "") + config).encode()).hexdigest()[:8], 16)
        s = (h % 1000) / 1000
        source = "MOCK (diem gia, khong phai mo hinh)"
    return {"pred": int(s >= 0.5), "score": round(float(s), 4), "verdict": "REAL" if s >= 0.5 else "FALSE",
            "latency_ms": 0.0, "source": source}
