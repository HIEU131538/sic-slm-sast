"""Kiem tra data/sarif_to_alerts.py tren du lieu mo phong Juliet (tests/fixtures)."""
import json
from pathlib import Path

from data.sarif_to_alerts import LEAK_RE, convert, parse_testcase

FIX = Path(__file__).parent / "fixtures"


def test_parse_testcase():
    t = parse_testcase("CWE78_OS_Command_Injection__char_environment_system_54b.c")
    assert t["testcase_id"] == "CWE78_OS_Command_Injection__char_environment_system_54"
    assert t["functional_variant"] == "char_environment_system" and t["flow_variant"] == 54
    t = parse_testcase("CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_81_goodG2B.cpp")
    assert t["functional_variant"] == "CWE129_fgets" and t["flow_variant"] == 81
    assert parse_testcase("io.c") is None


def test_convert_fixture():
    recs, exc = convert(FIX / "results_fixture.sarif", FIX / "juliet")
    assert [r["label"] for r in recs] == [1, 0]
    assert recs[0]["alert_id"] == "cmd-000001"
    assert sorted(e["reason"] for e in exc) == ["duplicate", "no_function", "off_target", "support_file"]
    bad = recs[0]
    assert "/* ALERT */" in bad["function_code"].split("\n")[14]          # dong system(data), dong 21 file goc - dong 7 bat dau ham
    assert len(bad["dataflow_path"]) == 3 and recs[1]["dataflow_path"] == []
    for r in recs:                                                          # khong lo nhan
        assert not LEAK_RE.search(r["function_code"])
        assert "FLAW" not in r["function_code"] and "FIX" not in r["function_code"]
