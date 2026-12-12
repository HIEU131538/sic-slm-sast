# Phụ lục cập nhật v1.2 — Thêm Flawfinder và CWE-122

Ngày: 11/12/2026 · Áp dụng cho: cả nhóm · Thay cho các phần tương ứng trong thẻ việc v1.1

## 1. Vì sao phải đổi

Pilot trên Juliet (thư mục s01) cho thấy **CodeQL gần như không báo nhầm**: tính trên 11 CWE, các luật bảo mật đúng loại lỗi chỉ sinh khoảng 105 cảnh báo sai, tập trung ở 3 luật. Với 3 CWE cũ (78, 134, 121) chỉ có **20 cảnh báo sai / 941**. Không đủ để fine-tune và đánh giá bộ lọc cảnh báo sai.

Flawfinder (dò theo mẫu, không theo dõi luồng dữ liệu) trên cùng thư mục s01 sinh **hơn 2.400 cảnh báo sai** ở CWE-121, 122, 134. Số liệu chi tiết: `docs/EXPERIMENT_LOG.md`.

## 2. Phạm vi mới

| | Cũ (v1.1) | Mới (v1.2) |
|---|---|---|
| Công cụ giai đoạn 1 | CodeQL | **CodeQL + Flawfinder** |
| CWE | 78, 134, 121 | **78, 121, 122, 134** |
| CWE-78 | CodeQL | Chỉ CodeQL (Flawfinder báo ở dòng `#define`, không gán nhãn được) |
| Mô hình, cấu hình A/B/Bnp/D, Big-Vul Test 2 | | Không đổi |

Vai trò của hai công cụ:
- **CodeQL:** ít cảnh báo, gần như toàn thật, có data-flow path → SLM phải **không bỏ sót**.
- **Flawfinder:** nhiều cảnh báo, phần lớn sai, không có path → SLM phải **lọc bỏ**.

## 3. Quy tắc gán nhãn mới (Juliet)

1. Chỉ giữ cảnh báo của luật **đúng loại lỗi** với thư mục (CWE của luật thuộc nhóm trong `configs/cwe_groups.json`).
2. Bỏ file có `w32` trong tên (chỉ dành cho Windows, CodeQL không biên dịch).
3. Cảnh báo trong hàm **good** → nhãn **0**.
4. Cảnh báo trong hàm **bad** → nhãn **1** khi (a) nằm trong **4 dòng** sau chú thích `/* FLAW` hoặc `/* POTENTIAL FLAW` của Juliet, **hoặc** (b) dòng đó gọi sang một hàm `bad` khác (vd `badSink(data)`, `badVaSinkB(data, data)`). Ngược lại → loại, lý do `bad_not_flaw_line`.
   - (a) cần vì Flawfinder báo cả dòng không phải chỗ lỗi.
   - (b) cần vì CodeQL (theo luồng dữ liệu) hay báo ở lời gọi sang hàm sink, còn chú thích FLAW nằm bên trong hàm sink. Kiểm tra trên CWE-134 s01: không có (b) thì 316/679 cảnh báo thật của CodeQL bị loại nhầm.
5. Bỏ hẳn luật Flawfinder **FF1013** (`buffer/char`): luật này báo mọi khai báo mảng, không phải lệnh ghi; trên s01 gần như luôn nhãn 0 (CWE-121: 246 sai / 0 thật) → mô hình sẽ học lối tắt theo tên luật. Danh sách luật bị loại nằm ở `_exclude_rules` trong `configs/cwe_groups.json` (lý do `excluded_rule`).

`label_source` mới: `juliet-function-flaw-line`.

## 4. Thay đổi trong repo

| File | Thay đổi |
|---|---|
| `configs/cwe_groups.json` | Thêm nhóm `CWE-122` (short `heap`) |
| `schema/alert.schema.json` | v1.1: thêm trường `tool` (`codeql` / `flawfinder`), thêm `CWE-122`, `label_source` mới |
| `data/sarif_to_alerts.py` | Đọc SARIF Flawfinder; bỏ w32; gán nhãn theo dòng FLAW (`--flaw-window`, mặc định 4); `alert_id` dạng `buf-ff-3fa2b9c01d` (không trùng khi gộp nhiều file) |
| `data/scan_juliet.sh` (mới) | Quét 1 thư mục bằng cả 2 công cụ và chuyển sang alerts |
| `data/survey_sarif.py` (mới) | Khảo sát nhanh: đếm thật/sai theo thư mục × luật |
| `data/sample_pilot.py` | Lấy mẫu theo từng nhóm CWE, giới hạn số biến thể chức năng |
| `data/build_juliet.sh` | Mặc định build thêm CWE-122 |
| `model/prompt.py` | Prompt v2: thêm dòng `Analyzer:` và CWE-122 |
| `paper/appendix/prompt.tex`, `docs/PROMPT_LOG.md`, `docs/EXPERIMENT_LOG.md` | Cập nhật theo trên |
| `tests/` | Thêm test Flawfinder, w32, dòng FLAW (10 test) |
| `requirements.txt` | Thêm `flawfinder` |

## 5. Việc của từng người thay đổi thế nào

**Bạn 1 (dữ liệu):**
- Quét bằng `bash data/scan_juliet.sh <TEN> <thu_muc>` cho từng thư mục của 4 CWE (thay cho các lệnh CodeQL rời).
- `split.py`: vẫn chia theo **biến thể chức năng**, làm riêng cho từng nhóm CWE; một biến thể phải nằm cùng một tập ở **cả hai công cụ**.
- `stats.py`: thống kê thêm theo cột `tool`.

**Bạn 2 (đánh giá):**
- Mọi chỉ số báo cáo **theo từng công cụ** và theo từng CWE, ngoài số tổng.
- FPRR chủ yếu có nghĩa trên cảnh báo Flawfinder; recall/missed quan trọng nhất trên cảnh báo CodeQL.
- Big-Vul (Test 2): lỗi bộ đệm trên mã thật gộp vào nhóm CWE-121 (không phân biệt stack/heap).

**Hiếu:** chạy pilot với prompt v2; sửa phần phương pháp và dữ liệu của paper.

## 6. Rủi ro cần nêu trong paper

- **Lối tắt theo công cụ:** nhãn tương quan mạnh với công cụ (CodeQL gần như toàn thật). Mô hình có thể đoán theo tên công cụ hoặc theo việc có path hay không. Cách xử lý: báo cáo theo từng công cụ; thêm thí nghiệm ẩn dòng `Analyzer:` để đo mức phụ thuộc.
- **Mẫu báo nhầm lặp lại:** Flawfinder báo theo tên hàm (strcpy, memcpy, printf…), nên cảnh báo sai lặp mẫu nhiều. Chia theo biến thể chức năng và kiểm tra trên Big-Vul để đo khả năng tổng quát.
- **Nhãn theo dòng FLAW** là xấp xỉ: Bạn 1 và Hiếu kiểm tra tay 30 mẫu ngẫu nhiên mỗi nhóm.

## 7. Paper cần sửa (Hiếu)

Abstract, mục Phương pháp (giai đoạn 1 có 2 công cụ), mục Dữ liệu (4 CWE, quy tắc nhãn), bảng dataset và per-CWE (thêm cột công cụ), phần Threats to validity (mục 6 ở trên).


## 8. Chia tập (bổ sung 12/12)
- Đơn vị chia: **họ biến thể**. CWE-121 và CWE-122 chung 1 pool (biến thể stack/heap cùng mẫu nguồn/đích thì cùng họ).
- Phân tầng theo "họ có cảnh báo sai của CodeQL" để val/test chắc chắn có loại này.
- Họ chứa biến thể pilot luôn vào train.
- Chi tiết: docstring `data/split.py`. Việc mới của từng bạn: `CAP_NHAT_BAN1_v1.2.md`, `CAP_NHAT_BAN2_v1.2.md`.
