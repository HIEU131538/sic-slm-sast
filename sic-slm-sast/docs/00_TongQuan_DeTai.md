# TỔNG QUAN ĐỀ TÀI

**Phát hiện lỗ hổng mã nguồn C/C++ bằng mô hình ngôn ngữ nhỏ (SLM) kết hợp phân tích tĩnh**
*Hướng tiếp cận: dùng SLM chạy cục bộ để xác minh và giảm cảnh báo sai của CodeQL*

Dự án SIC – KMA · 3 thành viên · 4 tuần · Phiên bản tài liệu: 1.1 (10/12/2026) – thêm Big-Vul làm Test 2

---

## 1. Tóm tắt trong 3 câu

1. Công cụ quét mã tĩnh (ở đây là **CodeQL**) tìm lỗ hổng nhanh nhưng **báo sai nhiều**, người kiểm tra phải xem từng cảnh báo.
2. Nhóm thêm một tầng thứ hai: một **mô hình ngôn ngữ nhỏ (Qwen2.5-Coder-1.5B)**, chạy được trên 1 GPU, đọc từng cảnh báo và đoán **thật hay sai**, để loại bớt cảnh báo sai.
3. Nhóm đo xem **mô hình chưa huấn luyện** và **mô hình đã tinh chỉnh (QLoRA)** loại được bao nhiêu cảnh báo sai và **bỏ sót nhầm** bao nhiêu lỗi thật.

---

## 2. Bài toán: vì sao cần làm?

**Phân tích tĩnh** = đọc mã nguồn để tìm lỗi mà không chạy chương trình. Để không bỏ sót, công cụ thường "nghi ngờ rộng", nên báo cả những chỗ không thể xảy ra lỗi.

Ví dụ cảnh báo **sai** mà công cụ dễ báo:

```c
char cmd[100] = "ls ";
strcat(cmd, "*.txt");      // dữ liệu là HẰNG SỐ, người dùng không điều khiển được
system(cmd);               // CodeQL có thể vẫn báo "command injection" ở đây
```

Ví dụ cảnh báo **thật**:

```c
char cmd[100] = "ls ";
strncat(cmd, getenv("ADD"), 100 - strlen(cmd) - 1);  // dữ liệu lấy từ biến môi trường
system(cmd);                                          // kẻ tấn công chèn được lệnh -> lỗi thật
```

Nếu mỗi ngày có hàng trăm cảnh báo, phần lớn là sai, người kiểm tra sẽ mất thời gian và dễ bỏ qua cả cảnh báo thật.

**Vì sao dùng mô hình NHỎ chạy cục bộ?**

- Mã nguồn của doanh nghiệp thường **không được phép gửi lên API bên ngoài** (ChatGPT, Claude…).
- Mô hình lớn chạy tại chỗ cần nhiều GPU đắt tiền. Mô hình 1,5B chạy được trên **Google Colab T4** hoặc GPU 8–16 GB.

---

## 3. Ý tưởng cốt lõi (core)

```
 Mã C/C++ ──► [TẦNG 1] CodeQL ──► Danh sách cảnh báo (+ đường đi dữ liệu)
                                         │
                                         ▼
                        [Bộ dựng ngữ cảnh] lấy hàm chứa cảnh báo,
                        đường đi dữ liệu, xoá comment, đổi tên lộ nhãn
                                         │
                                         ▼
                 [TẦNG 2] SLM Qwen2.5-Coder-1.5B trả lời REAL / FALSE
                                         │
                                         ▼
                 Điểm s (0→1): s ≥ ngưỡng → GIỮ cảnh báo; s < ngưỡng → LỌC
```

- **Tầng 1 – CodeQL:** quét mã, cho ra cảnh báo. Với lỗi dạng luồng dữ liệu (CWE-78, CWE-134), CodeQL còn cho biết **dữ liệu đi từ đâu (source) tới đâu (sink)**. Đây là ngữ cảnh rất có ích cho mô hình.
- **Tầng 2 – SLM:** đọc cảnh báo + hàm + đường đi, trả lời 1 từ: `REAL` (thật) hoặc `FALSE` (sai). Nhóm không đọc chữ mô hình sinh ra mà lấy **xác suất** của 2 từ đó để ra điểm `s`.
- **Nguyên tắc an toàn:** nếu có lỗi xử lý thì **giữ** cảnh báo. Thà giữ thừa còn hơn lọc nhầm lỗi thật.

---

## 4. Câu hỏi nghiên cứu (bài báo phải trả lời đúng 3 câu này)

| | Câu hỏi | So sánh |
|---|---|---|
| **RQ1** | Chưa huấn luyện gì, SLM loại được bao nhiêu cảnh báo sai, và lọc nhầm bao nhiêu cảnh báo thật? | A với B |
| **RQ2** | Tinh chỉnh QLoRA thay đổi kết quả đó ra sao? | B với D |
| **RQ3** | Tốn bao nhiêu thời gian/bộ nhớ, và chạy trên mã thật thì thế nào? | A, B, D trên Test 2 (Big-Vul) |

---

## 5. Các cấu hình thí nghiệm

| Mã | Cấu hình | Vai trò |
|---|---|---|
| **A** | Chỉ CodeQL, giữ mọi cảnh báo | Mốc gốc |
| **B** | CodeQL + SLM zero-shot (chưa huấn luyện) | Mốc "chưa tinh chỉnh" |
| **D** | CodeQL + SLM đã tinh chỉnh QLoRA, **cùng prompt với B** | Sản phẩm chính |
| Bnp (B-) | B nhưng bỏ đường đi dữ liệu | Phụ, chỉ làm nếu dư thời gian |

B và D dùng **cùng đầu vào, cùng prompt**. Vì vậy khác biệt giữa B và D chỉ đến từ việc tinh chỉnh.

**Để lại cho giai đoạn sau (ghi vào mục Future Work):** few-shot truy xuất ví dụ tương tự, ngữ cảnh liên hàm, đảm bảo recall bằng thống kê, bộ dữ liệu cảnh báo trên mã thật.

---

## 6. Dữ liệu

**Nguồn chính: Juliet C/C++ 1.3** (NIST SARD) – 64.099 chương trình test nhỏ, 118 loại CWE, công khai.
Nhóm chỉ lấy 3 loại:

| Nhóm | CWE | Ý nghĩa |
|---|---|---|
| `Cmd` | CWE-78 | Chèn lệnh hệ điều hành (`system`, `execl`, `popen`…) |
| `Fmt` | CWE-134 | Chuỗi định dạng không kiểm soát (`printf(data)`) |
| `Buf` | CWE-121 | Tràn bộ đệm trên ngăn xếp |

**Đặc điểm Juliet giúp gán nhãn tự động:** mỗi test case có hàm `..._bad` (chứa lỗi) và các hàm `good...` (đã sửa).
→ Cảnh báo nằm trong hàm `bad` = **thật (1)**; nằm trong hàm `good` = **sai (0)**.

**Ba việc bắt buộc để kết quả không "ảo":**

1. **Ẩn danh hoá:** xoá comment (`/* FLAW */`, `/* FIX */`) và đổi tên hàm/biến chứa `bad`, `good`, `CWE`, `G2B`, `B2G`. Nếu không, mô hình chỉ cần đọc tên là đoán đúng.
2. **Chia tập theo biến thể chức năng:** các test case cùng cặp nguồn–đích (ví dụ `char_environment_system_01` … `_84`) rất giống nhau, nên **phải nằm chung một tập** (train hoặc val hoặc test). Tỷ lệ 70/10/20.
3. **Kiểm tra tay** khoảng 150 nhãn để ước lượng sai số của cách gán nhãn tự động.

**Test 2 – mã thật (Big-Vul):** Big-Vul (Fan et al., MSR 2020) là bộ lỗ hổng C/C++ thật lấy từ các commit vá CVE trên GitHub. Nhóm lấy 2–3 dự án, checkout commit **trước khi vá**, chạy CodeQL, rồi gán nhãn: cảnh báo trùng **dòng bị bản vá sửa** → thật; cảnh báo ở hàm không bị vá → sai. Vì nhãn Big-Vul có nhiễu, mọi nhãn được **kiểm tra tay** (khoảng 50–100 cảnh báo).

**Vai trò các tập:**

| Tập | Nguồn | Dùng để |
|---|---|---|
| Train | Juliet | Huấn luyện QLoRA (D) |
| Val | Juliet | Chỉnh prompt, siêu tham số, chọn ngưỡng τ95 |
| Test 1 | Juliet | Kết quả chính RQ1, RQ2 |
| **Test 2** | **Big-Vul** | RQ3 – chỉ để kiểm tra, **không** dùng để chỉnh bất cứ thứ gì |

**Định dạng dữ liệu:** mỗi cảnh báo là 1 dòng JSON trong file `.jsonl`, theo `schema/alert.schema.json` (xem thẻ việc Bạn 1).

---

## 7. Đo bằng gì (metric)

Quy ước: **"dương tính" = cảnh báo thật**. "Giữ" = mô hình đoán thật, "lọc" = đoán sai.

| Chỉ số | Công thức | Ý nghĩa dễ hiểu |
|---|---|---|
| **Recall** | TP/(TP+FN) | Giữ lại được bao nhiêu % lỗi thật. **Quan trọng nhất về an toàn** |
| **Số lỗi thật bị lọc nhầm (FN)** | đếm | Ghi riêng, càng nhỏ càng tốt |
| **FPRR** | TN/(TN+FP) | Loại được bao nhiêu % cảnh báo sai. **Mục tiêu chính của đề tài** |
| Precision, F1 | chuẩn | Để so với các bài khác |
| MCC, AUPRC | chuẩn | Ổn định hơn khi số thật/sai chênh lệch |
| FPRR tại τ95 | – | Loại được bao nhiêu cảnh báo sai khi **ép giữ ≥95% lỗi thật** (ngưỡng chọn trên tập val) |
| Độ trễ, VRAM | ms, GB | Chứng minh chạy được cục bộ |

Cấu hình A luôn có Recall = 100%, FPRR = 0% (vì giữ hết). Mục tiêu là **tăng FPRR mà Recall giảm ít nhất có thể**.

**Thống kê:** D chạy 3 seed rồi lấy trung bình; khoảng tin cậy 95% bằng bootstrap; kiểm định McNemar giữa B và D. **Chỉ được viết "cải thiện" khi kiểm định cho thấy khác biệt có ý nghĩa.**

---

## 8. Phạm vi

**Làm:** 3 CWE trên C/C++; CodeQL; 1 mô hình (Qwen2.5-Coder-1.5B-Instruct); cấu hình A/B/D; Test 2 trên Big-Vul (50–100 cảnh báo); demo; bài viết dạng paper (EN + VI).

**Không làm (trong 4 tuần):** ngôn ngữ khác; nhiều công cụ quét; nhiều mô hình; few-shot truy xuất; phân tích liên tệp; sinh lời giải thích để chấm điểm.

**Kết quả có thể xảy ra và vẫn hợp lệ:** D không hơn B. Khi đó bài báo kết luận "với 1,5B tham số và dữ liệu Juliet, tinh chỉnh không cải thiện đáng kể", miễn là thí nghiệm sạch.

---

## 9. Sản phẩm nộp

1. Bài báo dạng hội thảo (IEEE 2 cột), **tiếng Anh + tiếng Việt** (thư mục `paper/`).
2. Kho mã GitHub: script dữ liệu, script đánh giá, prompt, cấu hình, log, dự đoán thô (CSV/JSONL).
3. Bộ dữ liệu cảnh báo (`.jsonl`).
4. Demo Gradio + video demo dự phòng.
5. Slide bảo vệ.

---

## 10. Phân công

| Người | Phụ trách |
|---|---|
| **Hiếu** (trưởng nhóm) | Thiết kế, quy tắc gán nhãn, chạy thử pipeline với 1 CWE, prompt, chạy SLM (B), QLoRA (D), phân tích lỗi, viết bài báo |
| **Bạn 1** – Dữ liệu | Chạy CodeQL trên Juliet, chạy và kiểm tra `sarif_to_alerts.py`, chia tập, kiểm tra tay nhãn, thống kê; tuần 3: chạy CodeQL trên các dự án Big-Vul |
| **Bạn 2** – Đánh giá & demo | Script tính metric + bootstrap + McNemar, bảng/biểu đồ, xuất số liệu sang LaTeX, demo Gradio; lọc CSV Big-Vul (tuần 2), bảng Test 2 (tuần 3) |
| Cả hai | Đọc tóm tắt 5 bài liên quan/người, dịch nháp, README, slide, video |

Chi tiết từng bạn: xem `01_TheViec_Ban1_DuLieu` và `02_TheViec_Ban2_DanhGia_Demo`.

---

## 11. Lịch 4 tuần

| Tuần | Hiếu | Bạn 1 | Bạn 2 | Mốc cuối tuần |
|---|---|---|---|---|
| 1 | Chạy thử CodeQL + SLM trên vài chục cảnh báo CWE-78; chốt prompt | Cài CodeQL, build Juliet, xuất JSONL cả 3 CWE (làm CWE-134 trước) | Viết `metrics.py` + test; khung demo với dữ liệu giả | Có JSONL đủ 3 CWE |
| 2 | Chạy A, B trên val/test; chuẩn bị dữ liệu train | Ẩn danh hoá, chia tập, kiểm tra tay 150 nhãn, thống kê | `evaluate.py` đầy đủ, xuất bảng/LaTeX cho A, B; lọc CSV Big-Vul | **Có kết quả A, B**; chốt 2–3 dự án Big-Vul |
| 3 | QLoRA (3 seed), chạy D, phân tích lỗi; kiểm tra tay nhãn Big-Vul | Chạy CodeQL trên dự án Big-Vul → `bigvul_to_alerts.py`; đọc bài | Biểu đồ, McNemar, bảng Test 2; demo nối mô hình thật | **Đủ kết quả A, B, D trên Test 1 và Test 2** |
| 4 | Viết bài, chốt bản EN/VI | Slide phần dữ liệu; README dữ liệu | Video demo; slide phần kết quả | Ngừng sửa code từ ngày 24 |

---

## 12. Rủi ro và cách xử lý

| Rủi ro | Dấu hiệu | Cách xử lý |
|---|---|---|
| Build Juliet / CodeQL lỗi | Ngày 4 chưa có JSONL | Hiếu hỗ trợ ngay; tạm dùng CWE-78 đã chạy thử |
| Quá ít cảnh báo cho CWE-121 | < 200 cảnh báo | Báo cáo trung thực; tập trung phân tích CWE-78/134 |
| Mất cân bằng thật/sai | Một lớp > 80% | Cân bằng khi huấn luyện; giữ phân phối tự nhiên ở tập test |
| Colab hết GPU | Bị ngắt phiên | Lưu checkpoint; dùng Kaggle làm dự phòng |
| Commit cũ của dự án Big-Vul không build được | `database create` lỗi | Dùng `--build-mode=none`, ghi rõ trong log và paper |
| Big-Vul ít cảnh báo trùng dòng bị vá | < 15 cảnh báo thật | Thêm dự án; báo cáo định tính nếu tập nhỏ |
| D không hơn B | Khoảng tin cậy trùng nhau | Báo cáo như một phát hiện, phân tích nguyên nhân |

---

## 13. Hướng phát triển (sau dự án)

Few-shot truy xuất ví dụ tương tự → ngữ cảnh liên hàm → ngưỡng có đảm bảo thống kê cho recall → bộ dữ liệu cảnh báo có nhãn trên mã thật (dựa vào commit vá CVE) → so sánh nhiều kích thước mô hình, SFT với RL.

---

## 14. Thuật ngữ

| Thuật ngữ | Nghĩa |
|---|---|
| SAST / phân tích tĩnh | Tìm lỗi bằng cách đọc mã, không chạy chương trình |
| Cảnh báo (alert) | Một vị trí công cụ cho là có lỗi |
| Cảnh báo sai (false positive) | Công cụ báo nhưng thực ra không có lỗi |
| Source / Sink | Nơi dữ liệu nguy hiểm đi vào / nơi dữ liệu gây hại khi tới |
| Taint / luồng dữ liệu bẩn | Theo dõi dữ liệu không tin cậy từ source tới sink |
| SARIF | Định dạng JSON chuẩn chứa kết quả quét |
| SLM | Mô hình ngôn ngữ nhỏ (≤ vài tỷ tham số) |
| Zero-shot | Dùng mô hình nguyên bản, không huấn luyện thêm |
| QLoRA | Tinh chỉnh nhẹ: chỉ học thêm một phần nhỏ tham số, mô hình gốc nén 4-bit |
| Recall / FPRR | Tỷ lệ giữ lỗi thật / tỷ lệ loại cảnh báo sai |
| Rò rỉ dữ liệu (leakage) | Tập test "giống" tập train, làm điểm cao giả tạo |

## 15. Tài liệu đọc trước (theo thứ tự)

1. CodeQL query help: `cpp/command-line-injection`, `cpp/tainted-format-string` (codeql.github.com)
2. NIST TN 1995 – Juliet 1.3 (mô tả bộ dữ liệu)
3. Kang et al., ICSE 2022 – rò rỉ dữ liệu khi đánh giá bộ lọc cảnh báo sai
4. LLM4SA (Wen et al., TKDD 2024) và LLM4FPM (Chen et al., arXiv 2411.03079) – hai bài gần đề tài nhất
5. QLoRA (Dettmers et al., NeurIPS 2023)
