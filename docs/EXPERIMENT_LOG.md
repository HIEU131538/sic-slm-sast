# Nhật ký thí nghiệm

## Môi trường (điền 1 lần, cập nhật khi đổi)
| Thành phần | Phiên bản |
|---|---|
| CodeQL CLI | |
| cpp-queries pack | 1.10.2 |
| Flawfinder | (ghi `flawfinder --version`) |
| Juliet | C/C++ 1.3 (SARD #112) |
| GPU | |
| Python / torch / transformers / peft / bitsandbytes | |

## Các lần chạy
| Ngày | run_id | Cấu hình | Dữ liệu | Prompt | Seed | Siêu tham số khác | Ghi chú / kết quả nhanh |
|---|---|---|---|---|---|---|---|
| | B-pilot-v1 | B | pilot | v1 | 0 | max_input 3072 | |

## Ghi chú dữ liệu

### 2026-12-11 — Khảo sát CodeQL trên Juliet (thư mục s01, suite cpp-security-and-quality)
Chỉ tính luật **đúng loại lỗi** của thư mục (gán nhãn theo tên hàm, chưa lọc dòng FLAW).

| Thư mục | Luật đúng loại | Thật | Sai |
|---|---|---|---|
| CWE-78 (228 testcase) | cpp/uncontrolled-process-operation | 88 | 0 |
| CWE-134 | cpp/tainted-format-string, cpp/non-constant-format | 679 | 20 |
| CWE-121 | suspicious-allocation-size, very-likely-overrunning-write, overflow-buffer | 154 | 0 |
| CWE-122 | bad-strncpy-size, very-likely-overrunning-write | 56 | 63 |
| CWE-415 | double-free, use-after-free | 121 | 22 |
| CWE-190, 416, 457, 476 | uncontrolled-arithmetic, use-after-free, uninitialized-local, redundant-null-check-simple | 443 | 0 |
| CWE-369, 401 | (không có luật trong suite) | 0 | 0 |

- CWE-78: CodeQL chỉ báo nguồn socket + sink popen/system (bỏ sót nguồn console và họ exec*); ~39% testcase của s01.
  Hàm goodG2B dùng chuỗi hằng → CodeQL không báo → 0 cảnh báo sai.
- `--threat-model local`: không đổi kết quả (88).
- Cùng một dòng CWE-134 có thể bị 2 luật cùng báo (tainted-format-string + non-constant-format).

### 2026-12-11 — Khảo sát Flawfinder 2.0.x trên cùng thư mục s01 (gồm cả file w32)
| Thư mục | Thật | Sai |
|---|---|---|
| CWE-121 | 380 | 542 |
| CWE-122 | 599 | 765 |
| CWE-134 | 441 | 1134 |
| CWE-78 | 0 | 0 — Flawfinder báo ở dòng `#define SYSTEM system`, ngoài hàm → không gán nhãn được |

**Quyết định v1.2:** giai đoạn 1 = CodeQL + Flawfinder; CWE = 78 (chỉ CodeQL), 121, 122, 134.
Nhãn: hàm good → 0; hàm bad → 1 chỉ khi cảnh báo nằm trong 4 dòng sau chú thích FLAW/POTENTIAL FLAW; bỏ file w32.


### 2026-12-11 — Chuyển lại SARIF s01 theo quy tắc v1.2 (lần 1, trước khi thêm (b) và loại FF1013)
| Nhóm | CodeQL thật/sai | Flawfinder thật/sai | Biến thể chức năng |
|---|---|---|---|
| CWE-78 | 88 / 0 | – | 2 |
| CWE-121 | 154 / 0 | 194 / 542 | 10 |
| CWE-122 | 56 / 63 | 285 / 765 | 10 |
| CWE-134 | 363 / 20 | 384 / 1008 | 10 |

- CodeQL CWE-134: 316 cảnh báo thật bị loại vì nằm ở lời gọi `badSink(...)`/`badVaSinkB(...)` → thêm quy tắc (b).
- Flawfinder FF1013 (`buffer/char`): CWE-121 246 sai / 0 thật, CWE-122 512 sai / 75 thật → loại luật này.
- Chỉ 10 biến thể chức năng mỗi nhóm ở s01 → cần quét thêm thư mục s02… (Juliet có: CWE-121 9 thư mục, CWE-122 11, CWE-134 6, CWE-78 9).

### 2026-12-12 — Quét đầy đủ 4 CWE (mọi thư mục con), quy tắc nhãn v1.2 (có (b), bỏ FF1013)
Lệnh: `bash data/scan_juliet.sh <cwe>_all testcases/<CWE…>` · kết quả: `data/processed/alerts_{cq,ff}_<cwe>_all.jsonl`

| Nhóm | CodeQL thật/sai | Flawfinder thật/sai | Biến thể chức năng (có cả 2 nhãn) | Lỗi biên dịch |
|---|---|---|---|---|
| CWE-78 | 1130 / 0 | 0 / 0 | 24 (0) | 304 / ~3100 file |
| CWE-121 | 1508 / 590 | 2652 / 3517 | 79 (61) | 0 / 7889 |
| CWE-122 | 1058 / 630 | 3012 / 3971 | 80 (62) | 0 / 9652 |
| CWE-134 | 2951 / 90 | 1920 / 5040 | 50 (45) | 98 / ~4100 |
| **Tổng** | | | **28 069 cảnh báo** | |

- Cảnh báo sai của CodeQL ở nhóm buffer đến từ `cpp/bad-strncpy-size` (464 + 504) và `cpp/unsafe-strcat` (126 + 126); ở s01 không thấy vì s01 không có biến thể strncpy/strcat.
- CWE-78 đầy đủ: thêm luật `cpp/command-line-injection` (320), vẫn 0 cảnh báo sai.
- Flawfinder: mọi luật đều có cả 2 nhãn, tỷ lệ thật khoảng 40% → không còn lối tắt theo tên luật.
- 4125 / 23 558 vị trí (file, dòng) có hơn 1 cảnh báo (2 công cụ hoặc 2 luật cùng báo).
- Data-flow path: CodeQL 4171 có / 3786 không; Flawfinder không bao giờ có.
- Cần xem lại: 304 file lỗi biên dịch ở CWE-78 và 98 ở CWE-134 (log đã bị ghi đè).

### 2026-12-12 — Chia tập v1.2 (`data/split.py`) + pilot mới
- Lần 1 (chia theo biến thể, seed 42, không phân tầng): test CWE-121/122 **không có cảnh báo sai nào của CodeQL**. Lý do: 1 220 cảnh báo sai CodeQL nhóm buffer chỉ nằm trong 5 họ (strncpy CWE193/CWE806, strcat), và pilot cũ đã lấy 3/5 họ.
- Sửa:
  - Gộp CWE-121 và CWE-122 thành 1 pool, chia theo **họ** (bỏ `c_/cpp_`, `alloca/declare/malloc/new`), vì code stack và heap cùng mẫu gần như trùng.
  - Phân tầng theo "họ có cảnh báo sai CodeQL"; mỗi tầng lấy test ≥ 20% trước (≥ 1 họ), rồi val ≥ 10%.
  - Pilot chọn theo họ, tối đa max(1, 20%) họ hiếm mỗi pool.
- Pilot mới: 100 cảnh báo, 6 họ / 12 biến thể (CWE134 char_console_fprintf/printf, CWE78 char_environment_popen/system, buffer CWE805_char_ncpy, CWE806_char_ncpy).
- Kết quả: train 18 197 (65%), val 3 679 (13%), test 6 193 (22%); 119 họ (77/15/27). Mọi ô (nhóm × công cụ) ở val/test có đủ 2 nhãn, trừ CWE-78. Kiểm tra rò rỉ OK.
- Test CodeQL sai: CWE-121 126, CWE-122 126, CWE-134 20 (chỉ từ 2 họ buffer: hạn chế cần nêu trong paper).
- `data/manual_check.csv`: 156 cảnh báo (12/ô), kiểm mù.
