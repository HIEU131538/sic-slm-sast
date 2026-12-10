# PHỤ LỤC CẬP NHẬT v1.1 (10/12/2026)

Đề tài SIC: *Phát hiện lỗ hổng C/C++ bằng SLM kết hợp phân tích tĩnh* · Người gửi: Hiếu

> File này **chỉ liệt kê những gì thay đổi** so với bản v1.0 các bạn đã nhận. Phần không nhắc tới giữ nguyên.
> Bản đầy đủ mới nhất luôn nằm trong repo GitHub, thư mục `docs/` – **repo là bản chuẩn**, khi hai nơi khác nhau thì làm theo repo.

---

## Tóm tắt thay đổi

| # | Thay đổi | Ai cần làm gì |
|-|----------|-------|
| 1 | Có **repo GitHub** chung; làm việc theo nhánh + Pull Request | Cả nhóm: nhận lời mời, clone repo |
| 2 | Script **`data/sarif_to_alerts.py`** đã viết sẵn (gán nhãn, ẩn danh, kiểm tra schema), có test | **Bạn 1:** không phải viết bước này nữa – chạy, đọc hiểu, kiểm tra kết quả |
| 3 | Chia tập: biến thể trong `data/pilot/pilot_variants.txt` **bắt buộc vào train** | **Bạn 1:** thêm vào `data/split.py` |
| 4 | Thêm **Big-Vul làm tập Test 2 (mã thật)** | Cả nhóm: đọc mục "Big-Vul" bên dưới |
| 5 | Big-Vul B1: lọc CSV, chọn dự án (tuần 2) · B4: bảng Test 2 trong `evaluate.py` (tuần 3) | **Bạn 2** |
| 6 | Big-Vul B2: checkout commit trước khi vá, chạy CodeQL trên 2–3 dự án (tuần 3) – **thay cho** mục "tập cảnh báo thật" cũ | **Bạn 1** |

Hạn các việc cũ **không đổi**.

---

## 1. Repo GitHub

```bash
git clone https://github.com/<Hieu>/sic-slm-sast.git
cd sic-slm-sast
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q tests          # phải thấy: 7 passed
```

Quy ước làm việc:
```bash
git checkout main && git pull
git checkout -b ban1/ten-viec          # hoặc ban2/ten-viec
# ... làm việc ...
git add <file> && git commit -m "data: mo ta ngan"
git push -u origin ban1/ten-viec
# lên GitHub bấm "Compare & pull request" → Hiếu duyệt rồi merge
```
Tiền tố commit: `data:`, `eval:`, `demo:`, `docs:`. **Không** commit Juliet, database CodeQL, file `.sarif` (đã có `.gitignore`).

Các file khung đã có sẵn trong repo, mỗi file ghi rõ đặc tả ở đầu: `data/split.py`, `data/stats.py`, `data/bigvul_filter.py`, `eval/*.py`, `demo/*.py`.

## 2. (Bạn 1) `sarif_to_alerts.py` đã có sẵn

Thẻ việc mục 5 (Bước 3) **đổi từ "viết" sang "chạy và kiểm tra"**:
```bash
python -m data.sarif_to_alerts --sarif data/raw/results.sarif --juliet-root $JULIET \
  --out data/processed/alerts_all.jsonl --excluded data/processed/excluded.csv
```
Việc của bạn:

- Đọc mục 5.1–5.7 trong thẻ việc để **hiểu** script làm gì.
- Kiểm tra kết quả: dòng cuối in `Kiem tra lo nhan: OK`; mở ngẫu nhiên 10 bản ghi xem code đã ẩn danh, có `/* ALERT */` đúng dòng chưa.
- Thấy trường hợp xử lý sai → ghi lại `alert_id` + mô tả, gửi Hiếu (đừng tự sửa quy tắc).

## 3. (Bạn 1) Quy tắc chia tập bổ sung

Trong `data/split.py`: **trước khi chia**, xếp mọi biến thể chức năng có trong `data/pilot/pilot_variants.txt` vào **train**; phần còn lại chia 70/10/20 như cũ. Lý do: Hiếu đã dùng các biến thể này để chỉnh prompt; nếu chúng rơi vào tập test thì kết quả test bị lạc quan giả.

## 4. Big-Vul – tập Test 2 (mã thật)

**Vì sao thêm:** Juliet là mã tổng hợp, nhỏ, theo khuôn. Thầy góp ý thêm Big-Vul (bộ lỗ hổng C/C++ thật, lấy từ các commit vá CVE trên GitHub) để kiểm tra pipeline có dùng được trên **mã thật** không.

**Vai trò các tập (đã chốt):**

| Tập | Nguồn | Dùng để |
|---|---|---|
| Train | Juliet | Huấn luyện QLoRA |
| Val | Juliet | Chỉnh prompt, siêu tham số, chọn ngưỡng |
| Test 1 | Juliet | Kết quả chính |
| **Test 2** | **Big-Vul** | Chỉ để **kiểm tra** – không train, không chỉnh gì trên tập này |

**Quy trình và người làm:**

| Bước | Việc | Ai | Khi nào |
|--|------------|---|---|
| B1 | Lọc CSV Big-Vul theo CWE (119/120/121/122/131/787/805/78/134) → `data/bigvul/candidates.csv`; thống kê dự án; gửi Hiếu 5–10 dự án ứng viên | **Bạn 2** | Ngày 9–11 |
| B2 | Với 2–3 dự án Hiếu chọn: clone, checkout `<commit_id>^` (bản còn lỗi), chạy CodeQL (`--build-mode=none`), chạy `data/bigvul_to_alerts.py` | **Bạn 1** | Tuần 3 |
| B3 | Kiểm tra tay toàn bộ nhãn (khoảng 50–100 cảnh báo) | **Hiếu** + Bạn 1 | Tuần 3 |
| B4 | Thêm bảng Test 2 vào `evaluate.py` (macro có hậu tố `Real`) | **Bạn 2** | Ngày 17–21 |

Lệnh chi tiết: **Bạn 1** xem thẻ việc v1.1 mục 9a; **Bạn 2** xem thẻ việc v1.1 mục 6b.

**Lưu ý chung:** nhãn Big-Vul gán tự động có nhiễu (nghiên cứu kiểm tra tay cho thấy tỷ lệ nhãn sai đáng kể), nên script chỉ cho **nhãn ước đoán**; nhãn cuối cùng là nhãn sau khi kiểm tra tay.

---

## Lịch cập nhật (chỉ các dòng thay đổi)

| Ngày | Bạn 1 | Bạn 2 |
|---|---|---|
| 4–6 | Chạy + kiểm tra `sarif_to_alerts.py` (thay vì viết) | — |
| 7–9 | `split.py` có thêm quy tắc pilot → train | — |
| 9–11 | — | **Big-Vul B1** |
| Tuần 3 | **Big-Vul B2** (thay mục "tập cảnh báo thật") | **Big-Vul B4** cùng lúc với chạy D |

Có thắc mắc gì nhắn Hiếu trong nhóm. Đọc xong nhờ các bạn **thả 1 reaction** để Hiếu biết đã nhận.
