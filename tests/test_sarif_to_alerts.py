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
    assert recs[0]["alert_id"].startswith("cmd-cq-") and len(recs[0]["alert_id"]) == 17
    assert len({r["alert_id"] for r in recs}) == len(recs)
    assert sorted(e["reason"] for e in exc) == ["duplicate", "no_function", "off_target", "support_file"]
    bad = recs[0]
    assert "/* ALERT */" in bad["function_code"].split("\n")[14]          # dong system(data), dong 21 file goc - dong 7 bat dau ham
    assert len(bad["dataflow_path"]) == 3 and recs[1]["dataflow_path"] == []
    for r in recs:                                                          # khong lo nhan
        assert not LEAK_RE.search(r["function_code"])
        assert "FLAW" not in r["function_code"] and "FIX" not in r["function_code"]


# ----------------------------------------------------------------------------- v1.1: Flawfinder, w32, dong FLAW
from data.sarif_to_alerts import is_flaw_line, near_flaw_comment  # noqa: E402

TC = "testcases/CWE78_OS_Command_Injection/s01/CWE78_OS_Command_Injection__char_environment_system_01.c"


def _sarif(tmp_path, results, tool="CodeQL"):
    s = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": tool, "rules": [
            {"id": "x/cmd", "properties": {"tags": ["external/cwe/cwe-078"], "kind": "problem"}}]}},
        "results": [{"ruleId": "x/cmd", "message": {"text": "m"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": u},
                                                         "region": {"startLine": l}}}]} for u, l in results]}]}
    p = tmp_path / "t.sarif"
    p.write_text(json.dumps(s))
    return p


def test_flawfinder_fixture():
    recs, exc = convert(FIX / "flawfinder_fixture.sarif", FIX / "juliet")
    assert [(r["tool"], r["label"], r["location"]["start_line"]) for r in recs] == \
        [("flawfinder", 1, 21), ("flawfinder", 0, 40)]
    assert all(r["schema_version"] == "1.1" and r["rule_cwes"] == ["CWE-78"] for r in recs)
    assert {e["reason"] for e in exc} == {"off_target", "excluded_rule"}   # FF1013 bi loai; luat buffer khac o thu muc CWE-78 = off_target
    for r in recs:
        assert not LEAK_RE.search(r["function_code"]) and not LEAK_RE.search(r["message"])


def test_w32_and_bad_not_flaw_line(tmp_path):
    w32 = TC.replace("char_environment_system", "char_environment_w32_spawnv")
    recs, exc = convert(_sarif(tmp_path, [(w32, 21), (TC, 10), (TC, 21), (TC, 40)]), FIX / "juliet")
    assert sorted(e["reason"] for e in exc) == ["bad_not_flaw_line", "w32"]   # dong 10 = khai bao mang trong bad
    assert [r["label"] for r in recs] == [1, 0]
    assert all(r["tool"] == "codeql" for r in recs)


def test_near_flaw_comment():
    lines = ["void f_bad(){", "  char b[10];", "  /* POTENTIAL FLAW: x */", "  system(b);", "", "", "", "  y();", "}"]
    assert near_flaw_comment(lines, 4, 1, 4)        # ngay sau chu thich
    assert not near_flaw_comment(lines, 2, 1, 4)    # truoc chu thich
    assert not near_flaw_comment(lines, 8, 1, 4)    # qua xa (5 dong)


def test_is_flaw_line_bad_call():
    lines = ["void x_bad(){", "  char *d = src();", "  if (k == 5)", "  {", "", "", "", "    badVaSinkB(d, d);", "  }", "}"]
    assert is_flaw_line(lines, 8, 1, 4)             # goi sang ham sink bad -> that
    assert not is_flaw_line(lines, 2, 1, 4)         # dong thuong, khong gan FLAW
