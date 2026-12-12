# Demo (Gradio)

Chuẩn bị (một lần): `pip install gradio flawfinder tree-sitter tree-sitter-c tree-sitter-cpp`.
Trước khi chạy: `git pull` để lấy `runs/` (kết quả B/D) và chạy `python -m eval.evaluate` để có `results/`.

**Laptop, không GPU (dùng khi báo cáo):**
```bash
python -m demo.app          # mở http://127.0.0.1:7860
```
- Tab 1: chọn cảnh báo trong tập test (lọc theo công cụ, CWE, nhãn, "D đúng / D sai"), xem code đã ẩn danh, nhãn thật, điểm của từng cấu hình và quyết định ở ngưỡng conformal.
- Tab 2: dán mã C → Flawfinder quét thật → điểm **giả** (mock), chỉ để minh hoạ giao diện.
- Tab 3: bảng `results/summary.md` + biểu đồ.

**Laptop, mô hình thật trên CPU (dự phòng khi không có GPU):** cần khoảng 6–8 GB RAM trống; mỗi cảnh báo mất vài giây.
```bash
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install transformers peft accelerate gradio flawfinder tree-sitter tree-sitter-c tree-sitter-cpp
BACKEND=real ADAPTER=<thư mục adapter đã giải nén> python -m demo.app
```

**Colab GPU, mô hình thật (tab 2 có điểm thật):** ô cuối của `notebooks/colab_D_train.ipynb`:
```bash
BACKEND=real ADAPTER=<thư mục adapter D> python -m demo.app --share   # in ra link *.gradio.live
```

Kịch bản demo gợi ý (3 phút):
1. Tab 3: kết quả tổng (giữ ≥95% lỗi thật, lọc được bao nhiêu % báo sai, so sánh A/B/D).
2. Tab 1: lọc CodeQL + CWE-121 + nhãn Sai → một cảnh báo `bad-strncpy-size` sai mà D lọc đúng. Sau đó lọc "D sai" để thành thật về lỗi của mô hình.
3. Tab 2: đoạn mã mẫu có sẵn → bấm Quét, chỉ ra `printf(msg)` (thật) và `strcpy(dst, "constant string")` (sai).
