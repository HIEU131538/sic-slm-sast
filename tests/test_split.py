"""Test chia tap: khong ro ri bien the/ho, pilot vao train, tang hiem co mat o val/test."""
from data.split import assign, check, family


def _rows():
    rows = []
    i = 0
    for g, prefix in (("CWE-121", ""), ("CWE-122", "c_")):
        for k in range(12):
            v = f"{prefix}CWE805_char_{'alloca_' if g == 'CWE-121' else ''}op{k}"
            for tool in ("codeql", "flawfinder"):
                for lab in (0, 1):
                    # chi 5 ho dau co canh bao sai cua CodeQL
                    if tool == "codeql" and lab == 0 and k >= 5:
                        continue
                    i += 1
                    rows.append({"alert_id": f"a{i}", "cwe_group": g, "functional_variant": v,
                                 "tool": tool, "label": lab})
    return rows


def test_family_merges_stack_and_heap():
    assert family("CWE-121", "CWE193_char_alloca_ncpy") == ("buffer", "CWE193_char_ncpy")
    assert family("CWE-122", "c_CWE193_char_ncpy") == ("buffer", "CWE193_char_ncpy")
    assert family("CWE-78", "char_environment_system") == ("CWE-78", "char_environment_system")


def test_split_no_leak_pilot_train_rare_everywhere():
    rows = _rows()
    pilot = {family("CWE-121", "CWE805_char_alloca_op0")}
    fs = assign(rows, pilot, seed=42)
    assert fs[("buffer", "CWE805_char_op0")] == "train"
    for r in rows:
        r["split"] = fs[family(r["cwe_group"], r["functional_variant"])]
    errors, warns = check(rows)
    assert errors == [] and warns == []
    rare = {r["split"] for r in rows if r["tool"] == "codeql" and r["label"] == 0}
    assert rare == {"train", "val", "test"}
    # chay lai ra dung ket qua cu
    assert assign(rows, pilot, seed=42) == fs
