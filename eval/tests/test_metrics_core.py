"""Test lo i cho eval/metrics.py (Hieu viet). Ban 2 viet them test doc lap o test_metrics.py."""
import math
import random

import numpy as np

from eval.metrics import bootstrap_ci, compute, conformal_tau, mcnemar_exact, to_pred


def test_hand_example():
    label = [1, 1, 1, 1, 0, 0, 0, 0, 0, 0]
    pred = [1, 1, 1, 0, 1, 0, 0, 0, 0, 1]
    score = [0.9, 0.8, 0.7, 0.3, 0.6, 0.2, 0.1, 0.4, 0.05, 0.55]
    m = compute(label, pred, score)
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (3, 1, 2, 4)
    assert math.isclose(m["recall"], 0.75) and math.isclose(m["precision"], 0.6)
    assert math.isclose(m["f1"], 2 / 3) and math.isclose(m["fprr"], 4 / 6)
    assert m["missed"] == 1 and abs(m["mcc"] - 0.4082) < 1e-4
    assert abs(m["auprc"] - 0.8929) < 1e-4


def test_zero_denominator_nan():
    m = compute([1, 1, 1], [1, 0, 1], [0.9, 0.1, 0.8])   # khong co canh bao sai (nhu CWE-78)
    assert math.isnan(m["fprr"]) and math.isnan(m["mcc"]) and math.isnan(m["auprc"])
    assert math.isclose(m["recall"], 2 / 3)


def test_mcc_matches_sklearn():
    from sklearn.metrics import matthews_corrcoef
    rng = random.Random(0)
    for _ in range(100):
        y = [rng.randint(0, 1) for _ in range(30)]; p = [rng.randint(0, 1) for _ in range(30)]
        m = compute(y, p)["mcc"]
        if not math.isnan(m):
            assert abs(m - matthews_corrcoef(y, p)) < 1e-9


def test_parse_fail_keeps():
    assert list(to_pred([0.1, None, 0.9, 0.2], [True, True, True, False])) == [0, 1, 1, 1]


def test_conformal_tau_examples():
    pos = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
    assert conformal_tau(pos, 0.10) == 0.1
    assert conformal_tau(pos, 0.20) == 0.2
    assert conformal_tau(pos, 0.05) == 0.0


def test_conformal_coverage_simulation():
    rng = np.random.default_rng(1)
    rec = []
    for _ in range(200):
        s = rng.beta(4, 2, 2000)
        tau = conformal_tau(s[:1000], 0.05)
        rec.append((s[1000:] >= tau).mean())
    assert np.mean(rec) >= 0.94


def test_mcnemar_and_bootstrap():
    assert mcnemar_exact([1, 1, 1], [1, 1, 1]) == 1.0
    assert mcnemar_exact([1] * 10, [0] * 10) < 0.01
    y = np.array([1, 0] * 50); cl = np.repeat(np.arange(10), 10)
    lo, hi = bootstrap_ci(cl, lambda idx: y[idx].mean(), n_boot=200)
    assert lo <= 0.5 <= hi
