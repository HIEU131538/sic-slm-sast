# CẬP NHẬT CHO BẠN 2 – ĐÁNH GIÁ, BIỂU ĐỒ & DEMO (v1.2, 12/12/2026)

Người gửi: Hiếu. File này **bổ sung và sửa** `02_TheViec_Ban2_DanhGia_Demo.md`. Chỗ nào hai file khác nhau thì **làm theo file này**.

Lý do đề tài đổi sang v1.2 nằm ở `PHU_LUC_CAP_NHAT_v1.2.md`, đọc mục 1–2 (khoảng 5 phút). Tóm tắt:
- Ngoài CodeQL, nhóm quét thêm bằng **Flawfinder**.
- Có thêm nhóm **CWE-122** (tràn bộ đệm trên heap).

> **Cập nhật 12/12, 11:00:** vì ngày 13/12 phải báo cáo, Hiếu đã viết trước bản lõi `eval/metrics.py`, `eval/evaluate.py`, `eval/make_fake_data.py` theo đúng các quy tắc dưới đây (test: `eval/tests/test_metrics_core.py`). **Việc gấp của bạn hôm nay:** (1) tự viết `eval/tests/test_metrics.py` **độc lập** (không chép test của Hiếu) từ ví dụ tính tay mục 4 thẻ cũ + test C4, chạy với `metrics.py` của Hiếu, báo nếu sai; (2) đọc `evaluate.py`, đối chiếu với C2–C6; (3) chạy thử `python -m eval.make_fake_data && python -m eval.evaluate --runs-dir runs_fake --out results_fake`; (4) dựng khung slide kết quả. Các mục còn lại (LaTeX, demo, Big-Vul) làm sau buổi báo cáo.

---

## 1. Tình trạng hiện tại

| Hạng mục | Tình trạng |
|---|---|
| **Dữ liệu thật** | ✅ Đã có trong repo: `data/processed/{train,val,test}.jsonl`. Không cần chờ dữ liệu giả nữa |
| Prompt + tập pilot | ✅ prompt v2, `data/pilot/alerts_pilot.jsonl` (100 cảnh báo) |
| Chạy mô hình B trên pilot | ⏳ Hiếu đang chạy trên Colab (`runs/B-pilot-v2.jsonl`). Chỉ dùng để chỉnh prompt, **không** dùng để đánh giá |
| Chạy B, Bnp trên val + test | ⏳ Sau pilot. Dự kiến bạn nhận `runs/B-seed0.jsonl` vào khoảng 15–16/12 |
| `eval/metrics.py`, `eval/evaluate.py`, `eval/make_fake_data.py` | ✅ bản lõi Hiếu đã viết (12/12) – bạn kiểm chứng và bổ sung LaTeX/biểu đồ sau |
| `data/bigvul_filter.py` | ❗ vẫn là khung – làm sau báo cáo |
| Demo | khung có sẵn (`demo/app.py`, `demo/mock_backend.py`) |

**Tập test (Juliet Test 1)** có 6 193 cảnh báo:

| Nhóm | CodeQL thật/sai | Flawfinder thật/sai |
|---|---|---|
| CWE-78 | 244 / 0 | – |
| CWE-134 | 609 / 20 | 432 / 1 134 |
| CWE-121 | 288 / 126 | 626 / 802 |
| CWE-122 | 214 / 126 | 690 / 882 |

Tập val có 3 679 cảnh báo, ô nào cũng có cả 2 nhãn (trừ CWE-78).

## 2. Thay đổi bắt buộc so với thẻ cũ

**C1. Dữ liệu.**
- Thêm trường `tool` ∈ {`codeql`, `flawfinder`}.
- `cwe_group` có thêm `CWE-122`.
- `alert_id` giờ là chuỗi băm, ví dụ `buf-cq-011f871a3e`, không còn số thứ tự. Luôn ghép dự đoán với cảnh báo bằng `alert_id`.
- File dự đoán `runs/*.jsonl` giữ nguyên schema.

**C2. Báo cáo theo công cụ (sửa R11).**
- Hai công cụ khác nhau rất xa: CodeQL chỉ ~16% cảnh báo sai, Flawfinder ~62%. Gộp chung sẽ che mất kết quả.
- Mọi bảng tính theo `tool` ∈ {codeql, flawfinder, all}, và theo `tool × cwe_group`.
- `summary.csv` thêm cột `tool`. `per_cwe.csv` có cột `tool, cwe_group`.

**C3. Mẫu số bằng 0 → `NaN` (sửa R6).**
- Thẻ cũ quy định trả 0.0. Sửa thành trả `float("nan")`, in cảnh báo, và khi xuất LaTeX thì ghi `--`.
- Lý do: CWE-78 chỉ có cảnh báo thật, nên FPRR và MCC không xác định. Ghi 0.0 sẽ bị hiểu nhầm là "không lọc được gì".
- AUPRC: nếu tập chỉ có 1 lớp thì trả `NaN`.
- Sửa test "mẫu số bằng 0" trong mục 4 cho khớp.

**C4. Thay ngưỡng τ95 bằng ngưỡng conformal theo lớp (thay R7).**

Trên tập **val** của cùng run, tính riêng cho từng công cụ *t*:
```
s_(1) ≤ s_(2) ≤ … ≤ s_(n)  = điểm score của các cảnh báo THẬT (label 1) của công cụ t, sắp tăng dần
k = floor(alpha * (n + 1))
nếu k == 0:  tau_t = 0.0          (quá ít mẫu → giữ hết)
ngược lại:   tau_t = s_(k)        (phần tử thứ k, đếm từ 1)
```
Áp `tau_t` lên tập **test** của công cụ t: `pred = 1 nếu score ≥ tau_t`.
- Chạy với `alpha = 0.05` (kết quả chính) và `alpha = 0.10` (phụ).
- **Ý nghĩa:** nếu cảnh báo thật ở val và test cùng phân phối (giả định exchangeable), một cảnh báo thật mới có điểm ≥ τ với xác suất ít nhất 1 − α. Nói cách khác, recall kỳ vọng ≥ 95%.
- Đây là công thức split conformal "classwise" chuẩn: lượng tử ⌈(n+1)(1−α)⌉ của điểm "lạ" 1 − score, viết lại theo score.
- Giữ tên macro `Recalltau`, `FPRRtau` (nghĩa mới). `summary.csv` thêm cột `alpha, tau_conf`.
- Không bao giờ chọn ngưỡng trên test. Big-Vul vẫn dùng τ lấy từ val của Juliet.

Test bắt buộc:
```python
pos_val = [0.1,0.2,0.3,0.4,0.5,0.6,0.7,0.8,0.9,1.0]   # n = 10
# alpha=0.10 -> k=floor(0.1*11)=1 -> tau=0.1
# alpha=0.20 -> k=floor(0.2*11)=2 -> tau=0.2
# alpha=0.05 -> k=floor(0.05*11)=0 -> tau=0.0
```
Thêm 1 test mô phỏng: sinh 2 000 điểm "thật" ngẫu nhiên, chia nửa val và nửa test, lặp 200 lần. Trung bình recall trên test phải ≥ 0.95 − 0.01 khi α = 0.05.

**C5. Bootstrap theo họ biến thể (sửa R9).**
- Lấy mẫu lại **các họ biến thể** có hoàn lại, không lấy mẫu từng cảnh báo.
- Họ của một cảnh báo: `from data.split import family; family(a["cwe_group"], a["functional_variant"])`.
- Lý do: cảnh báo cùng họ gần như cùng một đoạn code. Lấy mẫu theo cảnh báo sẽ cho khoảng tin cậy hẹp giả tạo. Tập test chỉ có 27 họ, nên CI sẽ rộng, và như vậy mới trung thực.
- Vẫn 1 000 lần, `default_rng(42)`, phân vị 2,5% và 97,5%.

**C6. McNemar (R10):** giữ nguyên, tính thêm riêng cho từng công cụ.

**C7. Bnp:** Flawfinder không có đường đi dữ liệu, nên với Flawfinder thì B và Bnp gần như trùng nhau. So sánh B và Bnp **chỉ báo cáo trên CodeQL**.

**C8. LaTeX.**
- Macro tổng giữ tên cũ (`\ResBRecall`…), nghĩa là "all".
- Thêm macro theo công cụ `\ResB<T><Metric>`, với `T` ∈ {`Cq`, `Ff`}. Ví dụ `\ResBCqRecall`, `\ResDFfFPRR`, `\ResDCqRecalltau`.
- `\NumTest…` thêm bản theo công cụ: `\NumTestCq`, `\NumTestCqReal`, `\NumTestCqFalse`, và tương tự cho `Ff`.
- Khung `table_per_cwe.tex` sẽ đổi thành 4 CWE × 2 công cụ. Hiếu sửa khung, bạn viết code theo khung mới. Trước khi Hiếu sửa xong, cứ xuất theo thứ tự: CWE-78, CWE-134, CWE-121, CWE-122; trong mỗi CWE thì CodeQL trước, Flawfinder sau; mỗi công cụ có 3 dòng A/B/D.

**C9. Dữ liệu giả.**
- `make_fake_data.py` đổi nhiệm vụ: sinh **dự đoán giả** cho `data/processed/{val,test}.jsonl` thật. Ví dụ B: score ~ Beta tuỳ nhãn. D: 3 seed.
- Vẫn giữ một bộ cảnh báo giả nhỏ (khoảng 60 dòng, có `tool`) để test chạy nhanh.

**C10. Demo.**
- Tab 1: thêm lọc theo công cụ, hiện `tool` và `rule_id`. Flawfinder không có đường đi dữ liệu thì ẩn khung đường đi.
- Tab 2: `scan_code()` (Hiếu viết) sẽ trả cảnh báo của cả 2 công cụ.

**C11. Big-Vul.**
- B1 giữ nguyên tập CWE (đã gồm 122 và 787).
- B4: bảng Test 2 cũng tách theo công cụ, áp τ conformal lấy từ Juliet val.

## 3. Việc của bạn (theo thứ tự ưu tiên)

| # | Việc | Hạn đề xuất |
|---|---|---|
| 1 | `eval/metrics.py` + `eval/tests/test_metrics.py`: các test mục 4 thẻ cũ, sửa theo C3, thêm test C4 | 14/12 |
| 2 | `make_fake_data.py` theo C9; `evaluate.py` chạy được trên `val/test.jsonl` thật với dự đoán giả: bảng theo công cụ, τ conformal, bootstrap theo họ, LaTeX, 3 biểu đồ | 16/12 |
| 3 | Chạy `evaluate.py` với `runs/B-seed0.jsonl` thật (Hiếu gửi), gửi `summary.csv` | khi có file |
| 4 | Big-Vul B1 (mục 6b thẻ cũ): danh sách 5–10 dự án | 18/12 |
| 5 | Demo bản giả, 3 tab, theo C10 | 21/12 |
| 6 | Nối mô hình D, Big-Vul B4, README, video, slide | tuần 4 |
| 7 | Tóm tắt 5 bài (mục 7 thẻ cũ) | 24/12 |

Lệnh kiểm tra nhanh dữ liệu thật:
```bash
git pull && python3 -c "
import json, collections
c = collections.Counter()
for s in ['val', 'test']:
    for l in open(f'data/processed/{s}.jsonl'):
        a = json.loads(l); c[(s, a['tool'], a['cwe_group'], a['label'])] += 1
for k, v in sorted(c.items()): print(k, v)"
```

## 4. Không được tự làm

- Không đổi quy tắc tính (mục 3 thẻ cũ cùng các sửa đổi C2–C6 ở trên). Thấy vấn đề thì ghi ví dụ cụ thể và hỏi.
- Không đọc file `test.jsonl` để chỉnh bất cứ thứ gì (ngưỡng, tham số…). Mọi lựa chọn đều làm trên val.
- Làm trên nhánh `ban2/...` rồi tạo PR, không push thẳng `main`.

## 5. Tóm tắt 1 dòng

Dữ liệu thật đã sẵn. Việc gấp nhất là **metrics.py + test**, sau đó là `evaluate.py` với 3 điểm mới: tách theo công cụ, ngưỡng conformal, bootstrap theo họ. Mọi thứ cần sẵn khi Hiếu gửi kết quả B (khoảng 15–16/12).
