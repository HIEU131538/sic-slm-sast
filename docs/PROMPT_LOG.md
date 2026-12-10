# Nhật ký prompt

Chỉ chỉnh prompt trên **dữ liệu pilot / tập val**. Mỗi phiên bản: tăng `PROMPT_VERSION` trong `model/prompt.py`.
Chọn phiên bản theo **AUPRC** (không phụ thuộc ngưỡng).

| Phiên bản | Ngày | Thay đổi so với bản trước | Lý do | Dữ liệu | Recall@0.5 | FPRR@0.5 | AUPRC | run_id |
|---|---|---|---|---|---|---|---|---|
| v1 | | Bản đầu (giống paper/appendix/prompt.tex) | – | pilot 60 | | | | B-pilot-v1 |
| v2 | | | | | | | | |

**Bản chốt:** … (nhớ cập nhật `paper/appendix/prompt.tex`)
