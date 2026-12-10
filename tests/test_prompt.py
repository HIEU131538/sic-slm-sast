import json
from pathlib import Path

from model.prompt import ALERT_MARK, build_messages, format_path, window_function

EX = Path(__file__).parents[1] / "examples/alerts_example.jsonl"


def test_build_messages_has_parts():
    a = json.loads(EX.read_text().splitlines()[0])
    m = build_messages(a)
    assert m[0]["role"] == "system" and m[1]["role"] == "user"
    u = m[1]["content"]
    for part in ("CWE-78", a["rule_id"], ALERT_MARK, "REAL or FALSE", "getenv"):
        assert part in u
    assert "Not provided." in build_messages(a, include_path=False)[1]["content"]


def test_window_keeps_alert_line():
    code = "\n".join(["void f()", "{"] + [f"  x{i}();" for i in range(100)] + ["  system(d); " + ALERT_MARK, "}"])
    w = window_function(code, 5)
    assert ALERT_MARK in w and w.startswith("void f()") and len(w.split("\n")) < 20


def test_format_path_empty():
    assert format_path([]) == "Not available for this rule."
