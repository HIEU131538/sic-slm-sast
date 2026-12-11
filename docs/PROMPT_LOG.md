# Nhật ký prompt

Chỉ chỉnh prompt trên **dữ liệu pilot / tập val**. Mỗi phiên bản: tăng `PROMPT_VERSION` trong `model/prompt.py`.
Chọn phiên bản theo **AUPRC** (không phụ thuộc ngưỡng).

| Phiên bản | Ngày | Thay đổi so với bản trước | Lý do | Dữ liệu | Recall@0.5 | FPRR@0.5 | AUPRC | run_id |
|---|---|---|---|---|---|---|---|---|
| v1 | 2026-12-10 | Bản đầu, chỉ CodeQL, 3 CWE | – | (không chạy: pilot CWE-78 toàn nhãn 1) | | | | – |
| v2 | 2026-12-11 | Thêm dòng `Analyzer:` (CodeQL / Flawfinder), thêm CWE-122 | Phạm vi v1.2: thêm Flawfinder + CWE-122 | pilot v1.2 | | | | B-pilot-v2 |
| v3 | | | | | | | | |

**Bản chốt:** … (nhớ cập nhật `paper/appendix/prompt.tex`)
