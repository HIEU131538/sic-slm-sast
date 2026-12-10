"""Kiem tra data/bigvul_to_alerts.py tren repo mo phong (tests/fixtures/bigvul_repo)."""
from pathlib import Path

from data.bigvul_to_alerts import convert, load_candidates, patched_lines

FIX = Path(__file__).parent / "fixtures"


def test_patched_lines_text_and_numbers():
    code = "int f()\n{\n    a = 1;\n    strcpy(b, c);\n}"
    assert patched_lines(code, 10, "    strcpy(b, c);") == {13}
    assert patched_lines(code, 10, "4") == {13}


def test_convert_fixture():
    cands = load_candidates(FIX / "bigvul_candidates.csv", "abc123")
    recs, exc, dropped = convert(FIX / "bigvul_fixture.sarif", FIX / "bigvul_repo", cands, max_neg=30)
    got = {(r["location"]["start_line"], r["label"]) for r in recs}
    assert got == {(9, 1), (17, 0)}                      # strcpy bi va = that; ham khac = sai
    assert sorted(e["reason"] for e in exc) == ["off_target", "uncertain_in_vuln_func"]
    assert all(r["split"] == "real" and r["source"] == "real-world" for r in recs)
    assert "/* ALERT */" in recs[0]["function_code"]
