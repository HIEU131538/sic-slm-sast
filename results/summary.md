# Ket qua tren Juliet test (tu dong sinh boi eval/evaluate.py)

Recall/FPRR o tau=0.5 va o nguong conformal (alpha=0.05, chon tren val, theo tung cong cu). CI 95%: bootstrap theo ho bien the.

## codeql

| Run | n (that/sai) | Recall@0.5 | FPRR@0.5 | AUPRC | AUROC | tau(a=.05) | Recall@tau | FPRR@tau [CI] | Bo sot@tau |
|---|---|---|---|---|---|---|---|---|---|
| A | 1627 (1355/272) | 100.0 | 0.0 | 0.833 | 0.500 | 0.000 | 100.0 | 0.0 | 0 |
| B-seed0 | 1627 (1355/272) | 0.0 | 100.0 | 0.773 | 0.328 | 0.254 | 94.4 | 1.5 [0.0, 40.0] | 76 |
| Bnp-seed0 | 1627 (1355/272) | 0.0 | 100.0 | 0.756 | 0.292 | 0.260 | 91.7 | 6.6 [1.8, 100.0] | 112 |
| Dfast-seed0 | 1627 (1355/272) | 94.2 | 98.5 | 0.998 | 0.991 | 0.434 | 95.8 | 91.9 [91.4, 100.0] | 57 |

## flawfinder

| Run | n (that/sai) | Recall@0.5 | FPRR@0.5 | AUPRC | AUROC | tau(a=.05) | Recall@tau | FPRR@tau [CI] | Bo sot@tau |
|---|---|---|---|---|---|---|---|---|---|
| A | 4566 (1748/2818) | 100.0 | 0.0 | 0.383 | 0.500 | 0.000 | 100.0 | 0.0 | 0 |
| B-seed0 | 4566 (1748/2818) | 0.0 | 100.0 | 0.427 | 0.523 | 0.301 | 85.8 | 12.9 [7.0, 18.7] | 248 |
| Dfast-seed0 | 4566 (1748/2818) | 96.1 | 49.4 | 0.839 | 0.873 | 0.531 | 94.3 | 50.5 [31.4, 63.7] | 100 |

## all

| Run | n (that/sai) | Recall@0.5 | FPRR@0.5 | AUPRC | AUROC | tau(a=.05) | Recall@tau | FPRR@tau [CI] | Bo sot@tau |
|---|---|---|---|---|---|---|---|---|---|
| A | 6193 (3103/3090) | 100.0 | 0.0 | 0.501 | 0.500 | -- | 100.0 | 0.0 | 0 |
| B-seed0 | 6193 (3103/3090) | 0.0 | 100.0 | 0.511 | 0.481 | -- | 89.6 | 11.9 [6.8, 16.9] | 324 |
| Dfast-seed0 | 6193 (3103/3090) | 95.3 | 53.7 | 0.933 | 0.921 | -- | 94.9 | 54.1 [32.1, 67.7] | 157 |

## Theo CWE (FPRR@tau conformal a=0.05 / Recall@tau)

| Run | Cong cu | CWE-78 | CWE-134 | CWE-121 | CWE-122 |
|---|---|---|---|---|---|
| A | codeql | -- / 100.0 | 0.0 / 100.0 | 0.0 / 100.0 | 0.0 / 100.0 |
| A | flawfinder |  | 0.0 / 100.0 | 0.0 / 100.0 | 0.0 / 100.0 |
| B-seed0 | codeql | -- / 100.0 | 20.0 / 97.2 | 0.0 / 88.5 | 0.0 / 87.9 |
| B-seed0 | flawfinder |  | 9.0 / 84.7 | 28.9 / 74.6 | 3.4 / 96.7 |
| Bnp-seed0 | codeql | -- / 100.0 | 90.0 / 92.6 | 0.0 / 86.8 | 0.0 / 86.4 |
| Dfast-seed0 | codeql | -- / 100.0 | 100.0 / 99.7 | 95.2 / 89.6 | 87.3 / 88.3 |
| Dfast-seed0 | flawfinder |  | 16.5 / 99.1 | 74.3 / 90.7 | 72.6 / 94.5 |

## McNemar (nguong conformal alpha=0.05, dung/sai tung canh bao)

| A | B | Cong cu | n | p |
|---|---|---|---|---|
| B-seed0 | Bnp-seed0 | codeql | 1627 | 0.005 |
| B-seed0 | Dfast-seed0 | all | 6193 | <0.001 |
| B-seed0 | Dfast-seed0 | codeql | 1627 | <0.001 |
| B-seed0 | Dfast-seed0 | flawfinder | 4566 | <0.001 |
