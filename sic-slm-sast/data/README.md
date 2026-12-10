# data/ – dữ liệu cảnh báo (phụ trách: Bạn 1)

Quy trình chi tiết: `docs/01_TheViec_Ban1_DuLieu.md`. Hướng dẫn chạy thử: `docs/HUONG_DAN_BAT_DAU.md` bước 6.

| File | Trạng thái | Việc |
|---|---|---|
| `build_juliet.sh` | có sẵn | lệnh build cho CodeQL |
| `find_function.py` | có sẵn, có test | tìm hàm chứa dòng, xoá comment |
| `sarif_to_alerts.py` | có sẵn, có test | SARIF → alerts.jsonl (mục 5 thẻ việc) |
| `sample_pilot.py` | có sẵn | lấy mẫu pilot |
| `split.py` | **Bạn 1 viết** | chia tập (mục 6) – biến thể trong `pilot/pilot_variants.txt` phải vào train |
| `stats.py` | **Bạn 1 viết** | thống kê + `paper/generated/dataset.tex` (mục 8) |
| `bigvul_filter.py` | **Bạn 2 viết** (tuần 2) | lọc Big-Vul → `bigvul/candidates.csv` |
| `bigvul_to_alerts.py` | có sẵn, có test | cảnh báo trên dự án Big-Vul → `bigvul/alerts_<project>.jsonl` (Test 2) |

## Lần chạy chính thức (điền khi chạy)
- Ngày: … · CodeQL: … · Lệnh đã chạy: …
- Build: … file OK, … file lỗi
- Cảnh báo: … (thật …, sai …) · Bị loại: … theo lý do …
