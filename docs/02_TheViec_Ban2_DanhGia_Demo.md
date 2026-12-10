# THẺ VIỆC – BẠN 2: ĐÁNH GIÁ, BIỂU ĐỒ & DEMO

Đề tài SIC: *Phát hiện lỗ hổng C/C++ bằng SLM kết hợp phân tích tĩnh* · Người giao: Hiếu · Phiên bản 1.1 (10/12/2026)

> Đọc trước file `00_TongQuan_DeTai` (khoảng 10 phút), nhất là mục 5 (cấu hình) và mục 7 (metric).

---

## 0. Tóm tắt phần việc của bạn

Bạn làm **bộ chấm điểm** và **bộ mặt** của đề tài:

```
alerts (đáp án, của Bạn 1) ──┐
                             ├──► evaluate.py ──► bảng CSV, biểu đồ, file số liệu LaTeX cho bài báo
predictions (của Hiếu)  ─────┘
                                  demo/app.py ──► giao diện Gradio để trình diễn khi bảo vệ
```

Mọi con số trong bài báo đều do script của bạn tính ra. **Một công thức sai = cả bài sai**, nên mọi hàm phải có test.

**Bạn cần hiểu:** Recall, Precision, F1, FPRR, MCC, AUPRC, bootstrap, kiểm định McNemar (thẻ này có giải thích), pandas, matplotlib, Gradio.
**Không cần hiểu:** CodeQL, cách huấn luyện mô hình.

**Bạn không cần chờ ai:** tuần 1 làm hết trên **dữ liệu giả** do bạn tự sinh. Khi có dữ liệu thật thì chỉ việc đổi đường dẫn.

---

## 1. Sản phẩm phải nộp

| # | File | Hạn |
|-|--------------------------|----|
| 1 | `eval/metrics.py` + `eval/tests/test_metrics.py` (pytest chạy qua hết) | Ngày 4 |
| 2 | `eval/make_fake_data.py` (sinh dữ liệu giả đúng schema) | Ngày 2 |
| 3 | `eval/evaluate.py` (1 lệnh ra toàn bộ kết quả) | Ngày 9 |
| 4 | `results/summary.csv`, `results/per_cwe.csv`, `results/figures/*.png` | khi có dữ liệu thật |
| 5 | `paper/generated/results.tex`, `paper/generated/table_per_cwe.tex`, `paper/figures/generated/*.pdf` | cùng lúc với #4 |
| 6 | `demo/app.py`, `demo/mock_backend.py` | Ngày 16 (bản giả), ngày 21 (nối mô hình thật) |
| 7 | `eval/README.md`, `demo/README.md` | Ngày 22 |
| 8 | **Big-Vul B1:** `data/bigvul_filter.py`, `data/bigvul/candidates.csv`, `data/bigvul/project_stats.csv` | Ngày 11 |
| 9 | **Big-Vul B4:** bảng Test 2 trong `evaluate.py` | Ngày 21 |

Cài đặt: `pip install pandas numpy scikit-learn statsmodels matplotlib gradio jsonschema pytest`

---

## 2. Dữ liệu đầu vào (định dạng đã chốt)

**a) File cảnh báo** – `data/processed/{val,test}.jsonl`, theo `schema/alert.schema.json`. Bạn chỉ cần các trường:
`alert_id`, `cwe_group` (`CWE-78` / `CWE-134` / `CWE-121`), `label` (1 = thật, 0 = sai), `split`, `function_code`, `message`, `dataflow_path` (cho demo).

**b) File dự đoán** – `runs/<run_id>.jsonl`, theo `schema/prediction.schema.json`. Mỗi dòng:
```json
{"schema_version":"1.0","alert_id":"cmd-000001","config":"B","run_id":"B-seed0","seed":0,
 "split":"test","pred":1,"score":0.83,"parse_ok":true,"latency_ms":412.0,"vram_peak_gb":2.1,"raw_output":"REAL"}
```

- `config`: `A`, `B`, `Bnp` (tuỳ chọn), `D`. Cấu hình D có 3 file (3 seed).
- `score` nằm trong [0,1]: điểm "là thật" của mô hình.
- Có ví dụ trong `examples/`.

## 3. Quy tắc tính (đã chốt – làm đúng y như dưới)

**R1. Lớp dương = cảnh báo thật (`label = 1`).** `pred = 1` nghĩa là **giữ** cảnh báo.

**R2. Tính lại `pred` từ `score`** với ngưỡng τ (mặc định 0,5): `pred = 1 nếu score ≥ τ`. Không tin trường `pred` trong file.

**R3. Lỗi xử lý thì giữ:** nếu `parse_ok == false` hoặc `score` rỗng → `pred = 1`. Đếm số trường hợp này và in ra.

**R4. Cấu hình A không có file:** `evaluate.py` tự tạo A từ file cảnh báo (`pred = 1`, `score = 1.0` cho mọi cảnh báo).

**R5. Ma trận nhầm lẫn:**

| | Thật (label 1) | Sai (label 0) |
|---|---|---|
| **Giữ** (pred 1) | TP | FP |
| **Lọc** (pred 0) | FN | TN |

**R6. Công thức** (mẫu số bằng 0 → trả về 0.0 và in cảnh báo):

| Tên trong code | Công thức | Ghi chú |
|------|--------------------------|-------|
| `recall` | TP/(TP+FN) | |
| `precision` | TP/(TP+FP) | |
| `f1` | 2·P·R/(P+R) | |
| `fprr` | TN/(TN+FP) | tỷ lệ cảnh báo sai bị loại |
| `missed` | FN | số nguyên |
| `mcc` | (TP·TN − FP·FN)/√((TP+FP)(TP+FN)(TN+FP)(TN+FN)) | |
| `auprc` | `sklearn.metrics.average_precision_score(label, score)` | bỏ qua với A |

**R7. Ngưỡng τ95 (chọn trên VAL, áp lên TEST):**
```
trên tập val của cùng run: xét các ngưỡng t = mọi giá trị score khác nhau (sắp giảm dần)
τ95 = t LỚN NHẤT sao cho recall_val(t) ≥ 0.95
áp τ95 lên tập test → tính recall_tau, fprr_tau
```
Không bao giờ chọn ngưỡng trên tập test.

**R8. Nhiều seed (cấu hình D):** tính metric cho từng seed rồi báo **trung bình ± độ lệch chuẩn**.

**R9. Khoảng tin cậy 95% (bootstrap):** lấy mẫu lại **các cảnh báo** của tập test có hoàn lại, 1000 lần, `numpy.random.default_rng(42)`. Mỗi lần tính metric (với D: tính cho từng seed rồi lấy trung bình). CI = phân vị 2,5% và 97,5%. Làm cho `recall` và `fprr`.

**R10. Kiểm định McNemar B và D:** với mỗi seed của D, lập bảng 2×2 theo việc **đoán đúng** (`pred == label`) của B và D trên cùng cảnh báo, rồi chạy `statsmodels.stats.contingency_tables.mcnemar(table, exact=True)`. Báo cáo **p lớn nhất** trong các seed (cách báo cáo thận trọng).

**R11. Theo từng CWE:** lặp lại R6 riêng cho mỗi `cwe_group`.

## 4. Bài test bắt buộc (`eval/tests/test_metrics.py`)

Dùng ví dụ dưới, **đã tính tay và đối chiếu với scikit-learn**:
```python
label = [1,1,1,1,0,0,0,0,0,0]
pred  = [1,1,1,0,1,0,0,0,0,1]
score = [0.9,0.8,0.7,0.3,0.6,0.2,0.1,0.4,0.05,0.55]
# TP=3, FN=1, FP=2, TN=4
# recall=0.75  precision=0.60  f1=0.6667  fprr=0.6667  missed=1  mcc=0.4082
# auprc (average_precision_score(label, score)) = 0.8929
```
Thêm test:

- mẫu số bằng 0 (ví dụ không có cảnh báo thật nào) → trả 0.0, không bị lỗi chia cho 0;
- R3: `parse_ok=false` → `pred` thành 1;
- R7: tự tạo dữ liệu val nhỏ, kiểm tra τ95 đúng;
- so `mcc` với `sklearn.metrics.matthews_corrcoef` trên 100 bộ ngẫu nhiên.

## 5. `evaluate.py` – đầu ra (ngày 5–9)

Lệnh:
```bash
python eval/evaluate.py --alerts-dir data/processed --runs-dir runs --out results --paper paper
```

**a) `results/summary.csv`**, mỗi dòng = 1 cấu hình (D đã lấy trung bình):
`config,n_runs,n,tp,fp,tn,fn,recall,precision,f1,fprr,missed,mcc,auprc,tau95,recall_tau,fprr_tau,recall_ci_lo,recall_ci_hi,fprr_ci_lo,fprr_ci_hi,parse_fail,latency_mean_ms,latency_p95_ms,vram_peak_gb`
Thêm `results/summary_per_run.csv` (từng seed) và `results/per_cwe.csv`.

**b) Biểu đồ** (matplotlib, lưu `.png` vào `results/figures/` và `.pdf` vào `paper/figures/generated/`):

1. `bar_recall_fprr`: cột Recall và FPRR cho A, B, D, có thanh sai số theo CI.
2. `pr_curve`: đường precision–recall của B và D trên test, đánh dấu điểm τ=0,5 và τ95.
3. `per_cwe_fprr`: FPRR theo từng CWE, nhóm theo cấu hình.
Chữ trên hình bằng **tiếng Anh** (bài báo dùng chung hình cho cả 2 bản), cỡ chữ ≥ 8pt khi in ở bề rộng 1 cột (~8,5 cm).

**c) `paper/generated/results.tex`**, đúng tên macro (mở file hiện có để xem đủ danh sách):
```latex
% FILE TU DONG SINH boi eval/evaluate.py. KHONG SUA TAY.
\newcommand{\ResBRecall}{93.4}          % X thuoc {A, B, Bnp, D}
\newcommand{\ResBPrec}{...}             % các metric: Recall Prec FOne FPRR Missed MCC AUPRC
\newcommand{\ResBFOne}{...}             %             Recalltau FPRRtau Lat VRAM RecallCI FPRRCI
...
\newcommand{\ResBRecallCI}{{\scriptsize[91.0, 95.6]}}
\newcommand{\NumTest}{...} \newcommand{\NumTestReal}{...} \newcommand{\NumTestFalse}{...}
\newcommand{\McNemarBD}{0.012}
\newcommand{\NumSeeds}{3}
```
**Định dạng số:**

- Recall, Prec, FOne, FPRR, Recalltau, FPRRtau: phần trăm, 1 chữ số thập phân (`93.4`)
- MCC, AUPRC: 3 chữ số thập phân (`0.712`)
- Missed, Num*: số nguyên
- Lat: ms, số nguyên; VRAM: GB, 1 chữ số thập phân
- McNemarBD: 3 chữ số thập phân; nếu < 0.001 thì ghi `<0.001`
- Giá trị không áp dụng (ví dụ AUPRC của A, cấu hình Bnp không chạy) → `--`

**d) `paper/generated/table_per_cwe.tex`**: giữ **đúng khung** file hiện có (9 dòng: 3 CWE × A/B/D, 5 cột số Recall, Prec, F1, FPRR, Missed), chỉ thay `\tbd` bằng số.

Sau khi chạy, mở Overleaf biên dịch thử: bảng phải hiện số thay cho `??` đỏ.

## 6. Demo Gradio (ngày 12–21)

**Mục tiêu:** chạy được trên **laptop không có GPU** khi bảo vệ, dùng kết quả đã lưu; nếu có GPU thì chạy mô hình trực tiếp.

**Giao tiếp với phần của Hiếu** (bạn viết bản giả trong `demo/mock_backend.py`, Hiếu viết bản thật cùng tên hàm):
```python
def verify(alert: dict, config: str = "D") -> dict:
    """Trả về {"pred": 0|1, "score": float, "verdict": "REAL"|"FALSE", "latency_ms": float}"""

def scan_code(c_code: str) -> list[dict]:
    """Quét 1 đoạn mã C bằng CodeQL, trả về danh sách alert dict đúng schema. (Hiếu cung cấp sau)"""
```
Trong `app.py`, chọn backend bằng biến môi trường: `BACKEND=mock` (mặc định) hoặc `BACKEND=real`.

**Ba tab:**

1. **Cảnh báo có sẵn:** lọc theo CWE → chọn `alert_id` → hiện `message`, đường đi dữ liệu, code hàm (`gr.Code(language="c")`), **nhãn thật**, kết quả đã lưu của A/B/D (đọc từ `runs/`, không cần GPU). Nút "Chạy lại mô hình" gọi `verify()`.
2. **Dán mã C:** ô nhập code → `scan_code()` → bảng cảnh báo → mỗi cảnh báo gọi `verify()` → tô màu xanh (giữ) / xám (lọc) kèm điểm `s`.
3. **Kết quả tổng:** hiện `summary.csv` dạng bảng và 3 biểu đồ.

Ghi `demo/README.md`: cài đặt, lệnh chạy, cách đổi backend. **Tuần 4 quay video 2–3 phút** dùng tab 1 và 3 (bản dự phòng nếu mất mạng hoặc máy lỗi lúc bảo vệ).

## 6b. Big-Vul – tập Test 2 (mã thật)

**Big-Vul là gì:** bộ dữ liệu lỗ hổng C/C++ thật (Fan et al., MSR 2020), mỗi dòng là một hàm trước/sau khi vá, gắn với CVE và CWE. Nhóm dùng nó **chỉ để kiểm tra** pipeline trên mã thật (không train, không chỉnh).

**B1 – Lọc dữ liệu (ngày 9–11).** Viết `data/bigvul_filter.py` (khung có sẵn, đọc docstring):

1. Tải file CSV Big-Vul theo link trong README của repo GitHub `ZeoVan/MSR_20_Code_Vulnerability_CSV_Dataset`.
2. `pandas.read_csv`, **in `df.columns` trước** (tên cột có thể có dấu cách) rồi ánh xạ sang tên chuẩn.
3. Giữ hàm có `vul == 1` và CWE thuộc {119, 120, 121, 122, 131, 787, 805, 78, 134}.
4. Ghi `data/bigvul/candidates.csv` với **đúng 7 cột**: `project, repo_url, commit_id, cve_id, cwe_id, func_before, lines_before` (`repo_url` cắt từ link commit).
5. Ghi `data/bigvul/project_stats.csv`: số hàm lỗi, số commit, các CWE của từng dự án.
6. Gửi Hiếu 5–10 dự án có nhiều hàm lỗi nhất, kèm link repo, để chọn 2–3 dự án (ưu tiên dự án C, cỡ vừa).

**B4 – Bảng Test 2 (ngày 17–21).** Trong `evaluate.py`, tính lại toàn bộ metric mục 3 cho các cảnh báo có `split == "real"` (A, B, D), ghi `results/summary_real.csv` và thêm vào `paper/generated/results.tex` các macro cùng tên nhưng có hậu tố `Real`, ví dụ `\ResDRecallReal`, `\ResDFPRRReal`, `\NumReal`, `\NumRealReal` (số cảnh báo thật), `\NumRealFalse`. Ngưỡng τ95 **vẫn lấy từ Juliet val**, không chọn lại trên Big-Vul. Tập này nhỏ nên **bỏ McNemar**, vẫn giữ bootstrap CI.

## 7. Việc phụ (tuần 2–3)

Đọc và tóm tắt **5 bài** (mỗi bài ≤ ½ trang, viết bằng lời của bạn, **không chép nguyên văn**):

1. Chen et al. – *LLM4FPM* (arXiv 2411.03079)
2. Iranmanesh et al. – *ZeroFalse* (arXiv 2510.02534)
3. Du et al. – *LLM4PFA* (arXiv 2506.10322)
4. Du et al. – *Reducing False Positives in Static Bug Detection with LLMs: An Empirical Study in Industry* (arXiv 2601.18844)
5. Dettmers et al. – *QLoRA* (NeurIPS 2023)

Mẫu: **Vấn đề · Cách làm · Dữ liệu · Kết quả chính (có số) · Metric họ dùng · Hạn chế · Liên quan gì tới đề tài mình**. Riêng mục "Metric họ dùng" giúp nhóm so sánh với cách đo của mình.

---

## 8. Lịch theo ngày

| Ngày | Việc | Báo Hiếu khi |
|---|---|---|
| 1 | Đọc tổng quan + thẻ này; cài thư viện | Có câu hỏi về metric |
| 2 | `make_fake_data.py`: sinh 300 cảnh báo giả (3 CWE, ~40% thật) + dự đoán giả cho B, D (3 seed) | — |
| 3–4 | `metrics.py` + test (mục 4) | **pytest chạy qua hết** |
| 5–9 | `evaluate.py`: CSV, bootstrap, McNemar, τ95, xuất LaTeX, biểu đồ | Gửi ảnh biểu đồ (dữ liệu giả) |
| 9–11 | **Big-Vul B1** (mục 6b) | Gửi danh sách 5–10 dự án |
| 10–11 | Chạy với dữ liệu thật A, B (Hiếu gửi `runs/`) | Gửi `summary.csv` |
| 12–16 | Demo bản giả (3 tab) | Gửi ảnh chụp màn hình |
| 17–21 | Chạy lại với D; nối `BACKEND=real`; **Big-Vul B4** (bảng Test 2) | Bảng LaTeX hiện số trên Overleaf |
| 22–24 | README, video demo, slide phần kết quả (3–4 slide) | — |

**Nhóm họp 30 phút vào ngày 4, 9 và 14.**

## 9. Tiêu chí "xong"

- [ ] `pytest` chạy qua hết, có test ví dụ mục 4
- [ ] `evaluate.py` chạy lại 2 lần cho **đúng cùng kết quả** (đã cố định seed)
- [ ] Số trong `summary.csv` khớp với số hiện trên PDF bài báo
- [ ] Demo chạy được trên máy không GPU với `BACKEND=mock`
- [ ] README ghi đủ lệnh chạy

## 10. Khi bị kẹt

Kẹt quá **2 giờ** thì nhắn Hiếu, gửi kèm lệnh, lỗi đầy đủ và những gì đã thử. **Không tự đổi quy tắc tính ở mục 3.** Nếu thấy quy tắc có vấn đề, ghi lại ví dụ cụ thể rồi hỏi.
