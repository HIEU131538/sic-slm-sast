# CẬP NHẬT CHO BẠN 1 – DỮ LIỆU (v1.2, 12/12/2026)

Người gửi: Hiếu. File này **thay cho các mục 3–6 và 8** trong `01_TheViec_Ban1_DuLieu.md`. Các mục khác của thẻ cũ vẫn dùng được, trừ chỗ nào file này nói khác.

Lý do đổi đề tài sang v1.2 nằm ở `PHU_LUC_CAP_NHAT_v1.2.md` (đọc mục 1–3, khoảng 5 phút).

> **Cập nhật 12/12, 11:00 – ngày 13/12 nhóm báo cáo kết quả.** Hôm nay bạn chỉ cần: (1) V1 (30 phút); (2) **V2 kiểm tay 156 nhãn** – xong trước 18:00, chạy `python3 -m data.stats` gửi Hiếu tỷ lệ khớp; (3) 2–3 slide phần dữ liệu (pipeline Juliet → CodeQL/Flawfinder → gán nhãn → chia tập; bảng số liệu mục 1; quy tắc nhãn + chia theo họ). V3–V6 làm sau buổi báo cáo.

---

## 1. Tình trạng hiện tại

Phần "chế tạo dữ liệu" Hiếu đã làm xong để kịp chạy mô hình. Bạn **không cần viết lại** mà chuyển sang **kiểm tra và hoàn thiện**.

| Việc trong thẻ cũ | Tình trạng | File |
|---|---|---|
| Quét Juliet bằng CodeQL | ✅ xong, toàn bộ 4 CWE | `data/scan_juliet.sh` (SARIF không commit) |
| Quét thêm bằng **Flawfinder** (mới) | ✅ xong | như trên |
| SARIF → `alerts.jsonl` (gán nhãn, ẩn danh) | ✅ xong, có test | `data/sarif_to_alerts.py` → `data/processed/alerts_{cq,ff}_<cwe>_all.jsonl` |
| `excluded.csv` | ✅ xong | `data/processed/excluded_*_all.csv` |
| Chia train/val/test (`split.py`) | ✅ Hiếu đã viết, có test | `data/split.py` → `data/processed/{train,val,test}.jsonl`, `split_families.csv` |
| Thống kê (`stats.py`) | ✅ Hiếu đã viết | `data/stats.py` → `paper/generated/dataset.tex` |
| Kiểm tra tay nhãn | ⏳ **việc của bạn** – file mẫu đã sinh sẵn | `data/manual_check.csv` (156 dòng) |
| Lỗi biên dịch, `data/README.md` | ⏳ **việc của bạn** | |
| Big-Vul (tuần 3) | ⏳ chưa làm | |

**Số liệu hiện tại** (`python -m data.stats`):

| Nhóm | Cảnh báo | Thật | Sai | Biến thể | Train | Val | Test |
|---|---|---|---|---|---|---|---|
| CWE-78 (cmd) | 1 130 | 1 130 | 0 | 24 | 733 | 153 | 244 |
| CWE-134 (fmt) | 10 001 | 4 871 | 5 130 | 50 | 6 556 | 1 250 | 2 195 |
| CWE-121 (stack) | 8 267 | 4 160 | 4 107 | 79 | 5 291 | 1 134 | 1 842 |
| CWE-122 (heap, **mới**) | 8 671 | 4 070 | 4 601 | 80 | 5 617 | 1 142 | 1 912 |
| **Tổng** | **28 069** | 14 231 | 13 838 | 233 | 18 197 | 3 679 | 6 193 |
| – CodeQL | 7 957 | 6 647 | 1 310 | | 5 129 | 1 201 | 1 627 |
| – Flawfinder | 20 112 | 7 584 | 12 528 | | 13 068 | 2 478 | 4 566 |

Bị loại: 51 413 (luật FF1013), 8 694 (luật không đúng nhóm CWE), 6 205 (file chỉ cho Windows), 4 356 (không tìm được hàm), 146 (trong hàm bad nhưng không phải dòng lỗi).

## 2. Thay đổi so với thẻ cũ (phải nắm để kiểm tra)

1. **4 nhóm CWE:** thêm CWE-122 (tràn bộ đệm trên heap). Thứ tự: CWE-78, CWE-134, CWE-121, CWE-122.
2. **2 công cụ:** mỗi cảnh báo có trường `tool` = `codeql` hoặc `flawfinder`.
   - CodeQL ít báo sai, có đường đi dữ liệu (`dataflow_path`).
   - Flawfinder báo theo mẫu tên hàm (strcpy, printf…), báo sai nhiều, không có đường đi dữ liệu.
3. **Quy tắc nhãn mới: theo dòng lỗi, không chỉ theo tên hàm.**
   - Cảnh báo nằm trong hàm `good*` → nhãn 0.
   - Cảnh báo nằm trong hàm `bad*` → nhãn 1 **chỉ khi** dòng đó nằm trong 4 dòng ngay sau comment `/* FLAW */` / `/* POTENTIAL FLAW */`, hoặc là lệnh gọi hàm có chữ `bad` (badSink…).
   - Trường hợp còn lại bị loại, lý do `bad_not_flaw_line`.
   - Chi tiết ở `PHU_LUC_CAP_NHAT_v1.2.md` mục 3.
4. **Chia tập theo "họ biến thể"** (`data/split.py`, đọc docstring đầu file):
   - CWE-121 và CWE-122 chia chung. Ví dụ biến thể stack `CWE193_char_alloca_ncpy` và heap `c_CWE193_char_ncpy` có code gần như giống nhau, nên được xếp chung họ `CWE193_char_ncpy` và luôn vào cùng một tập. Nếu để chúng lệch tập thì mô hình coi như đã thấy đề.
   - Chia theo tầng: cảnh báo sai của CodeQL chỉ nằm trong khoảng 5 họ buffer và các họ printf. Vì vậy script tách tầng để tập val/test chắc chắn có loại này.
   - Họ chứa biến thể pilot (Hiếu dùng để chỉnh prompt) luôn vào train.
   - Script tự kiểm tra rò rỉ: không biến thể/họ nào nằm ở 2 tập. Kết quả hiện tại: OK.

## 3. Việc của bạn (theo thứ tự)

### V1. Lấy code và kiểm tra tái lập – hôm nay (khoảng 30 phút)
```bash
cd <repo> && git pull
source ~/venvs/sic/bin/activate   # hoặc venv của bạn
pip install -r requirements.txt
python3 -m pytest -q tests        # phải ra 13 passed
python3 -m data.split --alerts data/processed/alerts_*_all.jsonl --out-dir data/processed
python3 -m data.stats
git status --short data/processed paper/generated   # KHÔNG được có file nào bị đổi
```
Nếu `git status` báo `train/val/test.jsonl` hoặc `dataset.tex` bị đổi, nghĩa là chạy lại không ra kết quả cũ. Khi đó báo Hiếu ngay, kèm output.

Sau đó đọc hiểu `data/split.py` và `data/sarif_to_alerts.py` (các hàm `near_flaw_comment`, `is_flaw_line`). Thấy chỗ nào xử lý sai thì ghi ví dụ cụ thể (file, dòng) và gửi Hiếu.

### V2. Kiểm tra tay nhãn – hạn 16/12
File `data/manual_check.csv` đã sinh sẵn 156 cảnh báo bằng `python -m data.sample_manual`:
- 12 cảnh báo cho mỗi ô (nhóm × công cụ × nhãn).
- Kiểm **"mù"**: file không ghi nhãn tự động và tên hàm, để bạn không bị ảnh hưởng.

Với mỗi dòng:
1. Mở **file gốc** Juliet tại cột `file`, dòng `line`. Đây là code chưa ẩn danh, nằm trong `$JULIET/<file>`.
2. Tự trả lời: *cảnh báo ở dòng này có phải lỗi thật không?* Ghi `label_manual` = `1` (thật), `0` (sai) hoặc `?` (không chắc, mô tả trong `note`). Đừng đoán.
3. Checklist:

| Nhóm | Cảnh báo là THẬT khi… |
|---|---|
| CWE-78 | Dữ liệu tới `system/exec*/popen` ở dòng này có thể đến từ bên ngoài (socket, file, biến môi trường, bàn phím) và không bị giới hạn về giá trị an toàn |
| CWE-134 | Tham số **định dạng** của `printf/fprintf/sprintf/snprintf/vprintf…` ở dòng này có thể đến từ bên ngoài |
| CWE-121 | Lệnh ghi ở dòng này (`strcpy, strncpy, memcpy, strcat`, vòng lặp ghi mảng…) có thể **vượt kích thước mảng trên stack** |
| CWE-122 | Như CWE-121 nhưng bộ đệm được cấp phát trên **heap** (`malloc/new`) |

   Lưu ý với Flawfinder: công cụ này báo mọi lệnh `strcpy/printf…`. Nhiều cảnh báo nằm ở dòng an toàn (ví dụ `printf("%s", data)` hoặc copy vào mảng đủ lớn), những cảnh báo đó là nhãn 0.
4. Làm xong chạy `python3 -m data.stats`. Dòng "Kiểm tay" sẽ in số dòng đã kiểm và số dòng khớp nhãn tự động. Gửi Hiếu kèm danh sách các dòng **không khớp**.

Nếu tỷ lệ khớp dưới 90% ở ô nào (ví dụ CWE-122 / Flawfinder / nhãn 0) thì đó là phát hiện quan trọng. Ghi lại vài ví dụ điển hình.

### V3. Điều tra lỗi biên dịch – hạn 17/12
Khi quét có 304/khoảng 3 100 file CWE-78 và 98/khoảng 4 100 file CWE-134 bị lỗi biên dịch (dưới 20%, chưa nghiêm trọng). Log đã bị ghi đè nên cần chạy lại phần biên dịch. Không cần CodeQL, khoảng 5–10 phút:
```bash
mkdir -p ~/build-check && cd ~/build-check
bash <repo>/data/build_juliet.sh $JULIET testcases/CWE78_OS_Command_Injection
grep -o "error: .*" build_errors.log | sed 's/‘[^’]*’/X/g' | sort | uniq -c | sort -rn | head -15
cp build_errors.log build_errors_cwe78.log
bash <repo>/data/build_juliet.sh $JULIET testcases/CWE134_Uncontrolled_Format_String
grep -o "error: .*" build_errors.log | sed 's/‘[^’]*’/X/g' | sort | uniq -c | sort -rn | head -15
```
Trả lời 3 câu và ghi vào `data/README.md`:
1. Lỗi chủ yếu là gì? Ví dụ thiếu header Windows, hàm chỉ có trên Windows.
2. Lỗi dồn vào những biến thể nào? Lệnh: `grep -o "CWE78_[A-Za-z_]*__[a-z_]*" build_errors.log | sort | uniq -c`.
3. Có sửa được bằng cờ biên dịch không (ví dụ thêm `-D...`)? **Không tự sửa `build_juliet.sh`**, chỉ đề xuất.

### V4. Hoàn thiện `data/README.md` – hạn 17/12
Điền mục "Lần chạy chính thức":
- **Phiên bản:**
  - `codeql version`
  - `codeql resolve qlpacks | grep cpp-queries` (Hiếu chạy ra 1.10.2)
  - `flawfinder --version`
- **Lệnh đã chạy** (Hiếu đã chạy đúng 4 lệnh này):
  ```bash
  bash data/scan_juliet.sh cwe78_all  testcases/CWE78_OS_Command_Injection
  bash data/scan_juliet.sh cwe134_all testcases/CWE134_Uncontrolled_Format_String
  bash data/scan_juliet.sh cwe121_all testcases/CWE121_Stack_Based_Buffer_Overflow
  bash data/scan_juliet.sh cwe122_all testcases/CWE122_Heap_Based_Buffer_Overflow
  python3 -m data.sample_pilot --alerts data/processed/alerts_*_all.jsonl --out data/pilot/alerts_pilot.jsonl
  python3 -m data.split --alerts data/processed/alerts_*_all.jsonl --out-dir data/processed
  python3 -m data.stats
  ```
- **Số liệu:** bảng ở mục 1, số file build lỗi (lấy từ V3), số cảnh báo bị loại theo lý do.
- Sửa bảng trạng thái file trong README: `split.py` và `stats.py` → "có sẵn, có test", thêm `sample_manual.py`, `scan_juliet.sh`, `survey_sarif.py`.

### V5. Big-Vul – tuần 3 (18–24/12, làm cùng Hiếu)
Làm như mục 9a thẻ cũ, nhưng **quét bằng cả 2 công cụ** cho mỗi commit:
```bash
# CodeQL: như thẻ cũ (build-mode=none) → data/raw/bigvul_<project>.sarif
# Flawfinder:
cd ~/bigvul_repos/<project> && flawfinder --sarif . > <repo-nhom>/data/raw/bigvul_<project>_ff.sarif
```
Hiếu sẽ bổ sung hỗ trợ Flawfinder cho `data/bigvul_to_alerts.py` trước khi bạn bắt đầu. Trong lúc chờ, bạn chuẩn bị trước: clone repo các dự án Bạn 2 đã chọn, chạy thử CodeQL `build-mode=none` trên 1 commit.

### V6. Tóm tắt 5 bài – hạn 24/12
Giữ nguyên danh sách và mẫu ở mục 9b thẻ cũ.

## 4. Không được tự làm

- Không sửa quy tắc nhãn (`sarif_to_alerts.py`) hay quy tắc chia (`split.py`). Thấy vấn đề thì ghi ví dụ và hỏi.
- **Không chạy lại `sample_pilot.py`**: pilot đổi thì phải chia lại toàn bộ và Hiếu phải chỉnh prompt lại.
- Không chạy lại `sample_manual.py` (script sẽ từ chối nếu `manual_check.csv` đã có). Không đổi tên cột của file đó.
- Không commit `data/raw/*.sarif`, Juliet, database CodeQL.
- Làm trên nhánh riêng (`ban1/...`) rồi tạo PR, không push thẳng `main`.

## 5. Tóm tắt 1 dòng

Dữ liệu đã có (28 069 cảnh báo, đã chia tập, không rò rỉ). Việc của bạn là **xác nhận dữ liệu đúng**: chạy lại ra cùng kết quả, kiểm tay 156 nhãn, giải thích lỗi biên dịch, viết README, rồi tuần 3 làm Big-Vul cùng Hiếu.
