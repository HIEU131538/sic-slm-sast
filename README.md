# sic-slm-sast

**Phát hiện lỗ hổng mã nguồn C/C++ bằng mô hình ngôn ngữ nhỏ (SLM) kết hợp phân tích tĩnh**
*Small Language Models with Static Analysis for C/C++ Vulnerability Detection: Local Verification of CodeQL Alerts*

Dự án SIC – Học viện Kỹ thuật Mật mã (KMA).

```
Mã C/C++ ──► [Tầng 1] CodeQL ──► cảnh báo + đường đi dữ liệu ──► [Tầng 2] Qwen2.5-Coder-1.5B ──► giữ / lọc
```

| Cấu hình | Mô tả |
|---|---|
| A | Chỉ CodeQL (giữ mọi cảnh báo) |
| B | CodeQL + SLM zero-shot |
| D | CodeQL + SLM tinh chỉnh QLoRA (cùng prompt với B) |
| Bnp | (tuỳ chọn) B nhưng không đưa đường đi dữ liệu |

**Dữ liệu:** Juliet C/C++ 1.3 → train / val / Test 1 · Big-Vul (mã thật, kiểm tra tay) → **Test 2**, chỉ để đánh giá.

## Cấu trúc repo

```
configs/        cwe_groups.json (nhóm CWE), qlora_v1.yaml (siêu tham số D)
schema/         alert.schema.json, prediction.schema.json   ← định dạng dữ liệu đã chốt
examples/       1 dòng mẫu cho mỗi schema
data/           [Bạn 1] build_juliet.sh, find_function.py, sarif_to_alerts.py, sample_pilot.py, split.py, stats.py
                bigvul_filter.py [Bạn 2], bigvul_to_alerts.py  ← Test 2 (mã thật, Big-Vul)
  raw/            SARIF (không commit)       processed/  alerts_all, train/val/test .jsonl
  pilot/          dữ liệu chạy thử CWE-78      bigvul/  candidates.csv, alerts_<project>.jsonl
model/          [Hiếu]  prompt.py, infer.py, train_qlora.py, inspect_scores.py
eval/           [Bạn 2] metrics.py, evaluate.py, make_fake_data.py, tests/
demo/           [Bạn 2] app.py (Gradio), mock_backend.py
notebooks/      colab_B_infer.ipynb, colab_D_train.ipynb
runs/           dự đoán của mỗi lần chạy (<run_id>.jsonl + .meta.json)
results/        bảng CSV, hình
paper/          bài báo LaTeX song ngữ (Overleaf, XeLaTeX)
docs/           tổng quan đề tài, thẻ việc, hướng dẫn, nhật ký prompt/thí nghiệm, trang kiến thức
tests/          test cho data/ và model/ (pytest)
```

## Bắt đầu nhanh

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q tests          # 5 test phải qua
```

Hướng dẫn đầy đủ (cài CodeQL, tải Juliet, chạy thử, Colab): **[docs/HUONG_DAN_BAT_DAU.md](docs/HUONG_DAN_BAT_DAU.md)**

## Lệnh chính

```bash
# Dữ liệu
codeql database create db_juliet --language=c-cpp --source-root=$JULIET \
  --command="bash data/build_juliet.sh $JULIET"
codeql database analyze db_juliet codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls \
  --format=sarif-latest --output=data/raw/results.sarif
python -m data.sarif_to_alerts --sarif data/raw/results.sarif --juliet-root $JULIET --out data/processed/alerts_all.jsonl
python -m data.split --alerts data/processed/alerts_all.jsonl --out-dir data/processed

# Mô hình (GPU / Colab)
python -m model.infer --alerts data/processed/val.jsonl data/processed/test.jsonl --config B --run-id B-seed0
python -m model.train_qlora --train data/processed/train.jsonl --val data/processed/val.jsonl --seed 0 --out checkpoints/D-seed0
python -m model.infer --alerts data/processed/val.jsonl data/processed/test.jsonl --config D --adapter checkpoints/D-seed0/adapter --seed 0 --run-id D-seed0

# Đánh giá
python -m eval.evaluate --alerts-dir data/processed --runs-dir runs --out results --paper paper
```

## Quy ước

- Không sửa tay `paper/generated/*.tex` (script sinh ra).
- Không chỉnh prompt / ngưỡng / siêu tham số bằng tập **test**.
- Mỗi lần chạy có `run_id` riêng; ghi vào `docs/EXPERIMENT_LOG.md`.
- Nhánh: `main` luôn chạy được; làm việc trên nhánh `ten/viec` rồi mở Pull Request.
