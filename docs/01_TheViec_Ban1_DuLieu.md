# THẺ VIỆC – BẠN 1: DỮ LIỆU & PHÂN TÍCH TĨNH

Đề tài SIC: *Phát hiện lỗ hổng C/C++ bằng SLM kết hợp phân tích tĩnh* · Người giao: Hiếu · Phiên bản 1.1 (10/12/2026)

> Đọc trước file `00_TongQuan_DeTai` (khoảng 10 phút) để hiểu đề tài. Thẻ này chỉ nói phần việc của bạn.

---

## 0. Tóm tắt phần việc của bạn

Bạn **chế tạo nguyên liệu** cho cả đề tài:

```
Juliet (mã C/C++) ──► CodeQL quét ──► results.sarif ──► [script của bạn] ──► alerts.jsonl
                                                         gán nhãn, ẩn danh,       (mỗi dòng = 1 cảnh báo,
                                                         chia train/val/test       đúng schema)
```

Mô hình của Hiếu và script đánh giá của Bạn 2 đều đọc file `alerts.jsonl` của bạn. **Nếu nhãn sai hoặc dữ liệu bị lộ đáp án, mọi kết quả phía sau đều sai.** Vì vậy phần này cần làm cẩn thận hơn là làm nhanh.

**Bạn cần hiểu:** CodeQL dùng để làm gì, ba loại lỗi CWE-78 / CWE-134 / CWE-121, cấu trúc file SARIF, cách Juliet đặt tên hàm.
**Không cần hiểu:** mô hình ngôn ngữ, QLoRA, prompt.

---

## 1. Sản phẩm phải nộp

| # | File | Mô tả | Hạn |
|-|------------------|------------|---|
| 1 | `data/raw/results.sarif` | Kết quả CodeQL trên 3 CWE | Ngày 4 |
| 2 | `data/processed/alerts_all.jsonl` | Toàn bộ cảnh báo đã gán nhãn + ẩn danh | Ngày 6 |
| 3 | `data/processed/{train,val,test}.jsonl` | Đã chia tập | Ngày 9 |
| 4 | `data/processed/excluded.csv` | Cảnh báo bị loại + lý do | Ngày 6 |
| 5 | `data/manual_check.csv` | 150 nhãn kiểm tra tay | Ngày 11 |
| 6 | `paper/generated/dataset.tex` | Số liệu thống kê cho bài báo (script sinh ra) | Ngày 11 |
| 7 | `data/README.md` | Cách chạy lại từ đầu, phiên bản CodeQL, ngày chạy | Ngày 12 |
| 8 | Code: `data/split.py`, `data/stats.py` (khung có sẵn trong repo) | Chạy lại được bằng 1 lệnh mỗi file | cùng hạn |

Các file mẫu có sẵn trong gói: `schema/alert.schema.json`, `examples/alerts_example.jsonl`, `starter/data/find_function.py` (đã chạy thử), `starter/data/build_juliet.sh` (chưa chạy với Juliet thật).

---

## 2. Chuẩn bị môi trường (ngày 1)

- **Máy:** Linux, hoặc Windows + **WSL2 Ubuntu**. Không chạy trực tiếp trên Windows.
- **CodeQL:** tải bản *CodeQL bundle* cho Linux (`codeql-bundle-linux64.tar.gz`) ở trang Releases của `github/codeql-action` trên GitHub, giải nén, thêm thư mục `codeql/` vào `PATH`. Kiểm tra bằng:
  ```bash
  codeql version          # ghi lại số phiên bản vào data/README.md
  ```
- **Trình biên dịch:** `sudo apt install build-essential`
- **Python ≥ 3.10:**
  ```bash
  pip install tree-sitter tree-sitter-c tree-sitter-cpp jsonschema pandas
  ```
- **Juliet C/C++ 1.3:** tải từ NIST SARD, test suite #112: https://samate.nist.gov/SARD/test-suites/112 (nút *Download*). Giải nén, bạn sẽ thấy `testcases/` và `testcasesupport/`.
- Tạo repo theo cấu trúc chung của nhóm, phần của bạn nằm trong `data/`. **Không commit** Juliet và database CodeQL (quá nặng), chỉ ghi cách tải trong README.

---

## 3. Bước 1 – Tạo database CodeQL (ngày 2–3)

**Làm thử với 1 CWE trước** (CWE-134 nhỏ hơn): sửa mảng `CWE_DIRS` trong `build_juliet.sh` chỉ còn thư mục CWE134. Chạy được rồi mới làm cả 3.

```bash
codeql database create db_juliet --language=c-cpp \
  --source-root=/duong/dan/juliet \
  --command="bash /duong/dan/build_juliet.sh /duong/dan/juliet" \
  --overwrite
```

Kiểm tra:

- Script in ra `Bien dich xong: X file OK, Y file loi`. Mở `build_errors.log` xem lỗi gì. Một số file lỗi do thư viện riêng Windows là bình thường. **Nếu > 20% file lỗi → báo Hiếu.**
- Ghi số file OK/lỗi vào `data/README.md`.

> Vì sao không dùng chế độ "không cần build"? Tài liệu GitHub cho biết chế độ đó với C/C++ có thể kém chính xác hơn. Juliet build được nên ta build.

## 4. Bước 2 – Chạy truy vấn, xuất SARIF (ngày 3–4)

```bash
codeql database analyze db_juliet \
  codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls \
  --format=sarif-latest --output=data/raw/results.sarif --download
```

Ta dùng bộ `security-and-quality` (bộ rộng nhất) vì muốn **có nhiều cảnh báo, kể cả sai**. Lọc theo CWE ở bước sau.

**Cấu trúc SARIF cần biết** (mở file bằng VS Code để xem):
```
runs[0].tool.driver.rules[]              ← danh sách luật (có thể nằm ở
runs[0].tool.extensions[*].rules[]          extensions nếu dùng query pack → tìm ở CẢ HAI chỗ)
   .id                                   vd "cpp/command-line-injection"
   .properties.tags[]                    vd "external/cwe/cwe-078"
   .properties.kind                      "problem" hoặc "path-problem"
runs[0].results[]                        ← mỗi phần tử = 1 cảnh báo
   .ruleId
   .message.text
   .locations[0].physicalLocation.artifactLocation.uri     → file
   .locations[0].physicalLocation.region.startLine         → dòng
   .codeFlows[0].threadFlows[0].locations[]                → đường đi dữ liệu (chỉ có với path-problem)
        .location.physicalLocation.artifactLocation.uri / .region.startLine
```

## 5. Bước 3 – Chuyển SARIF thành `alerts_all.jsonl` (ngày 4–6)

> **Cập nhật:** Hiếu đã viết sẵn `data/sarif_to_alerts.py` làm đúng các bước 5.1–5.7 bên dưới (có test trong `tests/`). Việc của bạn: **chạy** nó trên SARIF đầy đủ, **đọc hiểu** từng bước dưới đây để kiểm tra kết quả, báo lại nếu thấy trường hợp xử lý sai.
>
> `python -m data.sarif_to_alerts --sarif data/raw/results.sarif --juliet-root $JULIET --out data/processed/alerts_all.jsonl --excluded data/processed/excluded.csv`

Các bước script làm cho từng cảnh báo:

### 5.1 Xác định nhóm CWE của LUẬT
Lấy các số CWE từ tags (regex `external/cwe/cwe-(\d+)`), rồi ánh xạ:

| Nhóm | Số CWE trong tags |
|---|---|
| `CWE-78` | 78 |
| `CWE-134` | 134 |
| `CWE-121` | 119, 120, 121, 122, 131, 787, 805 |

Luật không thuộc nhóm nào → **bỏ qua** (không cần ghi vào excluded).

### 5.2 Đọc thông tin TEST CASE từ tên file
```python
import re
PAT = re.compile(r'^(CWE\d+)_(.+?)__(.+)_(\d{2})([a-z]?)(?:_(?:bad|good\w*))?\.(c|cpp)$')
# CWE78_OS_Command_Injection__char_environment_system_54b.c
#  -> CWE78 | OS_Command_Injection | char_environment_system | 54 | b
```

- `testcase_id` = `CWE78_OS_Command_Injection__char_environment_system_54`
- `functional_variant` = `char_environment_system`, `flow_variant` = `54`
- Nhóm CWE của test case: CWE78 → `CWE-78`, CWE134 → `CWE-134`, CWE121 → `CWE-121`.
- File trong `testcasesupport/` hoặc không khớp regex → **loại**, lý do `support_file`.

### 5.3 Tìm hàm chứa cảnh báo
Dùng `find_enclosing_function(path, line)` trong `starter/data/find_function.py`. Kết quả `None` → **loại**, lý do `no_function`.

### 5.4 Gán nhãn (quy tắc đã chốt – không tự ý đổi)
```
ten = function_name_raw.lower()
nếu nhóm CWE của luật ≠ nhóm CWE của test case   → LOẠI (lý do: off_target)
nếu "bad" có trong ten và "good" không có         → label = 1  (cảnh báo THẬT)
nếu "good" có trong ten                            → label = 0  (cảnh báo SAI)
còn lại (main, hàm phụ trợ…)                       → LOẠI (lý do: helper_function)
label_source = "juliet-function-name"
```
Tại sao đúng: trong Juliet, hàm `bad`/`badSink` chứa lỗi; `goodG2B` (nguồn an toàn), `goodB2G` (đích đã kiểm tra), `good1`… là bản đã sửa.

### 5.5 Gộp trùng
Cùng `(file, start_line, rule_id)` → giữ 1 bản.

### 5.6 Ẩn danh hoá (bắt buộc – để mô hình không "nhìn tên đoán nhãn")
Với `function_code` **và** từng dòng `code` trong `dataflow_path`:

1. Xoá comment: `strip_comments(code)` (giữ nguyên số dòng).
2. Đổi tên mọi định danh chứa (không phân biệt hoa thường) `bad`, `good`, `cwe`, `g2b`, `b2g`, `omit`:
   ```python
   LEAK = re.compile(r'(?i)(bad|good|cwe\d*|g2b|b2g|omit)')
   IDENT = re.compile(r'\b[A-Za-z_]\w*\b')
   # duyệt các định danh; nếu LEAK.search(tên) -> thay bằng fn_1, fn_2... (nhất quán trong 1 cảnh báo:
   #   cùng tên gốc -> cùng tên mới; dùng chung bảng đổi tên cho hàm và các bước đường đi)
   ```
3. Thêm `/* ALERT */` vào **cuối dòng cảnh báo** (dòng thứ `start_line - function_start_line` tính từ 0 trong code hàm).
4. **Kiểm tra tự động:** sau ẩn danh, `LEAK.search(function_code)` phải là `None` (trừ chữ `ALERT`). Nếu còn → in ra và sửa.

`function_name_raw` giữ **tên gốc** (để gán nhãn và tra cứu), nhưng trường này **không bao giờ** được đưa vào mô hình.

### 5.7 Ghi ra file

- Mỗi cảnh báo 1 dòng JSON, đúng `schema/alert.schema.json`. `alert_id` dạng `cmd-000001`, `fmt-000001`, `buf-000001`.
- Tạm để `"split": "train"`; bước 6 sẽ ghi đè.
- Cảnh báo bị loại → `excluded.csv` với cột `file,line,rule_id,reason`.
- Cuối script: kiểm tra mọi dòng với `jsonschema.validate`.

## 6. Bước 4 – Chia train/val/test (ngày 7–9)

Viết `data/split.py`. **Quy tắc đã chốt:**

- Đơn vị chia là **biến thể chức năng**: mọi cảnh báo cùng `(cwe_group, functional_variant)` phải nằm **cùng một tập**.
- Làm riêng cho từng nhóm CWE, mục tiêu ~70% / 10% / 20% số cảnh báo.
- `random.seed(42)`; sắp xếp danh sách biến thể theo tên rồi mới xáo, để chạy lại ra đúng kết quả cũ.

```python
for g in ["CWE-78", "CWE-134", "CWE-121"]:
    variants = sorted(set(a["functional_variant"] for a in alerts if a["cwe_group"] == g))
    rng = random.Random(42); rng.shuffle(variants)
    total = số cảnh báo của nhóm g; dem = 0
    for v in variants:
        if dem < 0.70 * total:   split = "train"
        elif dem < 0.80 * total: split = "val"
        else:                    split = "test"
        gán split cho mọi cảnh báo của v; dem += số cảnh báo của v
```
**Bắt buộc thêm:** các biến thể ghi trong `data/pilot/pilot_variants.txt` (Hiếu dùng để chỉnh prompt) phải được xếp vào **train** trước, rồi mới chia phần còn lại.

**Kiểm tra:** không có `functional_variant` nào xuất hiện ở 2 tập; in tỷ lệ thật/sai của từng tập. Nếu một tập không có cảnh báo thật hoặc không có cảnh báo sai → báo Hiếu.

## 7. Bước 5 – Kiểm tra tay 150 nhãn (ngày 9–11)

1. Lấy mẫu ngẫu nhiên (seed 42): mỗi CWE 50 cảnh báo, trong đó 25 nhãn 1 và 25 nhãn 0 (thiếu thì lấy hết).
2. Mở **file gốc** (code chưa ẩn danh) tại đúng dòng, trả lời theo checklist:

| CWE | Cảnh báo là THẬT khi… |
|---|---|
| CWE-78 | Dữ liệu đi tới `system/exec*/popen` có thể đến từ bên ngoài (socket, file, biến môi trường, bàn phím) và **không** bị giới hạn về giá trị an toàn |
| CWE-134 | Tham số **định dạng** của `printf/fprintf/sprintf/snprintf/vprintf…` có thể đến từ bên ngoài |
| CWE-121 | Thao tác ghi (`strcpy, memcpy, strcat`, vòng lặp ghi mảng…) có thể **vượt kích thước** mảng trên stack |

3. Ghi vào `data/manual_check.csv`: `alert_id,label_auto,label_manual,agree,note`. Ô `note` ghi ngắn lý do khi không đồng ý.
4. Gửi file cho Hiếu. Hiếu kiểm lại 30 dòng ngẫu nhiên để đối chiếu.

> Trường hợp thật sự không chắc: ghi `label_manual = ?` và mô tả trong `note`. Đừng đoán.

## 8. Bước 6 – Thống kê cho bài báo (ngày 11)

Viết `data/stats.py`: đọc các file đã chia, in bảng ra màn hình **và** ghi file `paper/generated/dataset.tex` với **đúng tên macro** sau (thay số thật vào `{...}`):

```latex
% FILE TU DONG SINH boi data/stats.py. KHONG SUA TAY.
\newcommand{\DataCmdAlerts}{1234}   % Cmd = CWE-78, Fmt = CWE-134, Buf = CWE-121, All = tổng
\newcommand{\DataCmdReal}{...}      % số nhãn 1
\newcommand{\DataCmdFalse}{...}     % số nhãn 0
\newcommand{\DataCmdGroups}{...}    % số functional_variant
\newcommand{\DataCmdTrain}{...}     % số cảnh báo trong train
\newcommand{\DataCmdVal}{...}
\newcommand{\DataCmdTest}{...}
... lặp lại cho Fmt, Buf, All ...
\newcommand{\DataExcluded}{...}      % tổng số cảnh báo bị loại
\newcommand{\DataManualChecked}{...} % số dòng đã kiểm tay (không tính dấu ?)
\newcommand{\DataManualAgree}{...}   % số dòng agree = true
```
Số nguyên viết thường, không dấu phẩy ngăn cách (ví dụ `1234`). Mở `paper/generated/dataset.tex` hiện có để xem đủ danh sách tên.

## 9. Việc tuần 3 (nhẹ hơn)

**a) Big-Vul – Test 2, mã thật (cùng Hiếu):** Bạn 2 đã lọc sẵn `data/bigvul/candidates.csv` và chọn 2–3 dự án. Với **mỗi commit** trong danh sách:

```bash
# 1. Lấy mã TRƯỚC khi vá (commit cha của commit vá)
git clone <repo_url> ~/bigvul_repos/<project>
cd ~/bigvul_repos/<project> && git checkout <commit_id>^

# 2. Tạo database ở chế độ không build (commit cũ của dự án thật thường khó build; ghi rõ trong log)
codeql database create ~/codeql-dbs/bv_<project> --language=c-cpp --source-root=. --build-mode=none --overwrite

# 3. Quét
codeql database analyze ~/codeql-dbs/bv_<project> codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls \
  --format=sarif-latest --output=<repo-nhom>/data/raw/bigvul_<project>.sarif

# 4. Gán nhãn tự động theo dòng bị vá (script có sẵn, có test)
cd <repo-nhom>
python -m data.bigvul_to_alerts --sarif data/raw/bigvul_<project>.sarif --repo ~/bigvul_repos/<project> \
  --candidates data/bigvul/candidates.csv --commit <commit_id> --out data/bigvul/alerts_<project>.jsonl
```

Ghi vào `data/README.md`: dự án, commit, cách build (bình thường hay `build-mode=none`), số cảnh báo thật/sai. Khi gộp nhiều dự án, dùng `--id-start` để `alert_id` không trùng. **Nhãn là ước đoán** → Hiếu và bạn cùng kiểm tra tay từng cảnh báo trước khi dùng. Big-Vul **không bao giờ** dùng để train hay chỉnh prompt.

**b) Đọc và tóm tắt 5 bài** (mỗi bài ≤ ½ trang, viết bằng lời của bạn, **không chép nguyên văn**):

1. Black – *Juliet 1.3 Test Suite: Changes From 1.2* (NIST TN 1995)
2. Kang et al. – *Detecting False Alarms from Automatic Static Analysis Tools: How Far are We?* (ICSE 2022)
3. Wen et al. – *Automatically Inspecting Thousands of Static Bug Warnings with LLM* (LLM4SA, TKDD 2024)
4. Ding et al. – *Vulnerability Detection with Code Language Models: How Far Are We?* (PrimeVul, ICSE 2025)
5. Klieber et al. – *Using LLMs to Adjudicate Static-Analysis Alerts with Error Reduction Techniques* (arXiv 2607.09979)

Mẫu tóm tắt: **Vấn đề · Cách làm · Dữ liệu · Kết quả chính (có số) · Hạn chế · Liên quan gì tới đề tài mình**.

---

## 10. Lịch theo ngày

| Ngày | Việc | Báo Hiếu khi |
|---|---|---|
| 1 | Cài môi trường, tải Juliet, đọc file tổng quan | Cài xong / kẹt quá 2 giờ |
| 2–3 | Bước 1 với CWE-134 → rồi cả 3 CWE | Có database |
| 3–4 | Bước 2: có `results.sarif` | **Gửi file SARIF** |
| 4–6 | Bước 3: `alerts_all.jsonl` + `excluded.csv` | Gửi số lượng mỗi CWE, mỗi nhãn |
| 7–9 | Bước 4: chia tập | Gửi bảng tỷ lệ |
| 9–11 | Bước 5 + 6 | Gửi `manual_check.csv`, `dataset.tex` |
| 12 | `data/README.md` | — |
| Tuần 3 | Mục 9a (Big-Vul), 9b | Gửi số cảnh báo Big-Vul của từng dự án |
| Tuần 4 | Slide phần dữ liệu (2–3 slide) | — |

**Nhóm họp 30 phút vào ngày 4, 9 và 14.**

## 11. Tiêu chí "xong"

- [ ] Mọi dòng trong `.jsonl` qua `jsonschema.validate`
- [ ] Không còn `bad/good/cwe/g2b/b2g/omit` trong `function_code` và `dataflow_path[*].code`
- [ ] Không có `functional_variant` nào nằm ở 2 tập
- [ ] Chạy lại `sarif_to_alerts` → `split` → `stats` ra **đúng** kết quả cũ
- [ ] `data/README.md` ghi đủ: phiên bản CodeQL, lệnh đã chạy, số file build lỗi, số cảnh báo bị loại theo từng lý do

## 12. Khi bị kẹt

Kẹt quá **2 giờ** thì nhắn Hiếu, gửi kèm: (1) lệnh đã chạy, (2) thông báo lỗi đầy đủ, (3) đã thử những gì. Không tự sửa quy tắc gán nhãn hay quy tắc chia tập. Nếu thấy quy tắc có vấn đề, ghi lại ví dụ cụ thể và hỏi.
