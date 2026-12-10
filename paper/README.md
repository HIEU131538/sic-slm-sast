# Khung bài báo (LaTeX, song ngữ EN/VI)

## Cách dùng trên Overleaf
1. Nén cả thư mục `paper/` thành .zip → Overleaf: **New Project → Upload Project**.
2. **Menu → Compiler → XeLaTeX** (bắt buộc, vì cần font có dấu tiếng Việt).
3. **Menu → Main document**: chọn `main_en.tex` hoặc `main_vi.tex` để xem từng bản.

## Cấu trúc
| File / thư mục | Nội dung | Ai sửa |
|---|---|---|
| `main_en.tex` | Bản tiếng Anh, **bản gốc** | Hiếu |
| `main_vi.tex` | Bản tiếng Việt, cập nhật theo bản EN | Hiếu (+ bạn dịch nháp) |
| `common/preamble.tex` | Gói, font, kiểu listing | ít khi sửa |
| `common/macros.tex` | `\TODO`, `\tbd`, tên cấu hình `\CfgA/B/D`, bật/tắt chế độ nháp | Hiếu |
| `figures/pipeline.tex` | Hình pipeline (TikZ), chữ song ngữ bằng `\EnVi{EN}{VI}` | dùng chung |
| `tables/*.tex` | Bảng dữ liệu, cấu hình, kết quả, chi phí | dùng chung |
| `appendix/prompt.tex` | Prompt dùng cho B và D | Hiếu |
| `generated/*.tex` | **Số liệu do script sinh ra**, không sửa tay | script của Bạn 1, Bạn 2 |
| `refs.bib` | Tài liệu tham khảo (đã đối chiếu nguồn, mục ghi `% KIEM TRA` cần xem lại) | Hiếu |

## Quy ước
- **Số liệu không gõ tay.** Bảng và câu trong bài dùng macro như `\ResDRecall`, `\DataAllAlerts`.
  Script đánh giá ghi đè `generated/results.tex`, script thống kê dữ liệu ghi đè `generated/dataset.tex`.
  Chạy lại script → biên dịch lại → cả hai bản EN/VI tự cập nhật.
- **Chữ đỏ `[TODO: ...]`** là chỗ cần điền. `??` đỏ là số liệu chưa có.
  Khi nộp bản cuối: đổi `\drafttrue` thành `\draftfalse` trong `common/macros.tex`.
- **Chữ dùng chung cho cả hai bản** (hình, bảng): viết `\EnVi{English}{Tiếng Việt}`.
- **Giọng văn:** mô tả khách quan; chỉ dùng "cải thiện / tốt hơn" khi khác biệt có ý nghĩa thống kê
  (khoảng tin cậy, kiểm định McNemar). Tránh "tuyệt đối", "hoàn toàn", "vượt trội", "đột phá".

## Thứ tự viết đề xuất
1. Tuần 1: Background, Approach (đã có khung), chốt hình pipeline.
2. Tuần 2: Experimental Setup (dữ liệu, cấu hình, metric) khi có số thống kê dữ liệu.
3. Tuần 3: Results, Discussion (phân tích lỗi).
4. Tuần 4: Introduction → Abstract → Title → Conclusion; dịch/cập nhật bản VI.

## Ghi chú
- Template dùng lớp `IEEEtran` (có sẵn trên Overleaf). Đã biên dịch thử cấu trúc bằng XeLaTeX;
  hình thức cuối cùng xem trên Overleaf.
- Tài liệu arXiv trong `refs.bib`: trước khi nộp, kiểm tra xem bài đã được đăng ở hội nghị/tạp chí chưa
  để trích bản chính thức.

## Thư mục `preview/`
Hai file PDF trong `preview/` chỉ để xem nhanh nội dung và cấu trúc. Chúng được biên dịch bằng một lớp
thay thế đơn giản (môi trường dựng không có `IEEEtran.cls`), nên **bố cục chưa đúng chuẩn IEEE**.
Bản chuẩn: biên dịch trên Overleaf với XeLaTeX. Có thể xoá thư mục này trước khi tải lên Overleaf.
