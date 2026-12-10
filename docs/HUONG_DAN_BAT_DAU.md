# HƯỚNG DẪN BẮT ĐẦU – dành cho Hiếu (trưởng nhóm)

Làm theo thứ tự. Mỗi bước có **lệnh**, **kết quả mong đợi** và **khi lỗi thì làm gì**.
Ký hiệu `$` là lệnh gõ trong terminal (không gõ dấu `$`).

| Bước | Việc | Thời gian ước tính |
|---|---|---|
| 1 | Tạo repo GitHub, đẩy khung lên | 20 phút |
| 2 | Mời 2 bạn, chốt quy ước làm việc | 10 phút |
| 3 | Cài môi trường máy (WSL2 Ubuntu) | 30 phút |
| 4 | Cài CodeQL | 15 phút |
| 5 | Tải Juliet | 10 phút |
| 6 | Chạy thử CodeQL trên CWE-78 → dữ liệu pilot | 1–2 giờ |
| 7 | Chạy SLM (cấu hình B) trên Colab | 1 giờ |
| 8 | Vòng chỉnh prompt + chốt ngân sách token | 1–2 buổi |

---

## Bước 1 – Tạo repo GitHub

### 1.1 Cài git và GitHub CLI (trong WSL Ubuntu)
```bash
$ sudo apt update && sudo apt install -y git gh
$ git config --global user.name  "Duong Ngoc Hieu"
$ git config --global user.email "email-github-cua-cau@example.com"
$ git config --global init.defaultBranch main
$ gh auth login        # chọn GitHub.com → HTTPS → Login with a web browser → dán mã vào trình duyệt
$ gh auth status       # phải thấy "Logged in to github.com"
```

### 1.2 Giải nén khung repo và đẩy lên
```bash
$ mkdir -p ~/projects && cd ~/projects
$ unzip /duong/dan/toi/sic-slm-sast.zip     # tạo thư mục sic-slm-sast/
$ cd sic-slm-sast
$ git init
$ git add .
$ git commit -m "Khung du an: schema, data/model starter, paper, docs"
$ gh repo create sic-slm-sast --private --source=. --remote=origin --push
```
**Kết quả:** mở `https://github.com/<tên-của-cậu>/sic-slm-sast` thấy đủ thư mục.

> Không dùng `gh`? Tạo repo trống trên web (New repository → Private, **không** tick README), rồi:
> ```bash
> $ git remote add origin https://github.com/<ten>/sic-slm-sast.git
> $ git push -u origin main
> ```

### 1.3 Kiểm tra khung chạy được
```bash
$ python3 -m venv .venv && source .venv/bin/activate
$ pip install -r requirements.txt
$ python -m pytest -q tests
```
**Kết quả:** `5 passed`.

---

## Bước 2 – Mời 2 bạn và quy ước làm việc

```bash
$ gh api -X PUT repos/<ten>/sic-slm-sast/collaborators/<github-ban-1> -f permission=push
$ gh api -X PUT repos/<ten>/sic-slm-sast/collaborators/<github-ban-2> -f permission=push
```
(Hoặc web: Settings → Collaborators → Add people.)

Bảo vệ nhánh `main` (web: Settings → Branches → Add rule → `main` → tick *Require a pull request before merging*).

**Quy ước gửi cho cả nhóm:**
```bash
# Mỗi việc một nhánh
$ git checkout main && git pull
$ git checkout -b ban1/sarif-full          # ten/viec
# ... sửa code ...
$ git add data/ && git commit -m "data: chay sarif_to_alerts cho 3 CWE"
$ git push -u origin ban1/sarif-full
$ gh pr create --fill                       # mở Pull Request, Hiếu duyệt rồi merge
```
Tiền tố commit: `data:`, `model:`, `eval:`, `demo:`, `paper:`, `docs:`.

---

## Bước 3 – Môi trường máy (Windows → WSL2 Ubuntu)

```powershell
# PowerShell (Admin), chỉ làm 1 lần
wsl --install -d Ubuntu
```
Trong Ubuntu:
```bash
$ sudo apt install -y build-essential python3-venv python3-pip unzip wget
$ gcc --version && python3 --version        # Python >= 3.10
```
> Làm việc trong `~/projects` (ổ Linux), **không** trong `/mnt/c/...` – CodeQL và build chậm hơn nhiều trên ổ Windows.

---

## Bước 4 – Cài CodeQL (bundle có sẵn bộ truy vấn C/C++)

```bash
$ mkdir -p ~/tools && cd ~/tools
$ wget https://github.com/github/codeql-action/releases/latest/download/codeql-bundle-linux64.tar.gz
$ tar -xzf codeql-bundle-linux64.tar.gz          # tạo ~/tools/codeql/
$ echo 'export PATH="$HOME/tools/codeql:$PATH"' >> ~/.bashrc && source ~/.bashrc
$ codeql version
$ codeql resolve qlpacks | grep cpp-queries     # phải thấy codeql/cpp-queries
```
Ghi số phiên bản `codeql version` vào `docs/EXPERIMENT_LOG.md` (cần cho phần Implementation của paper).

---

## Bước 5 – Tải Juliet C/C++ 1.3

1. Mở https://samate.nist.gov/SARD/test-suites/112 → **Download** (file zip ~ vài trăm MB).
2. Giải nén:
```bash
$ mkdir -p ~/datasets && cd ~/datasets
$ unzip /mnt/c/Users/<ban>/Downloads/<ten-file-juliet>.zip -d juliet_tmp
$ ls juliet_tmp                                  # tìm thư mục chứa testcases/ và testcasesupport/
$ mv juliet_tmp/<thu-muc-do> ~/datasets/juliet   # sao cho có ~/datasets/juliet/testcases
$ export JULIET=~/datasets/juliet && echo 'export JULIET=~/datasets/juliet' >> ~/.bashrc
$ ls $JULIET/testcases | grep -E "CWE78_|CWE134_|CWE121_"
$ ls $JULIET/testcases/CWE78_OS_Command_Injection
```
Nếu thư mục CWE78 có các thư mục con `s01`, `s02`… thì bước 6 dùng `s01`; nếu không có, dùng cả thư mục CWE78.

---

## Bước 6 – Chạy thử CodeQL trên CWE-78 (tạo dữ liệu pilot)

Mục đích: (1) có ~60 cảnh báo để chỉnh prompt ngay, không chờ Bạn 1; (2) phát hiện sớm vấn đề trong quy trình dữ liệu.

```bash
$ cd ~/projects/sic-slm-sast && source .venv/bin/activate
$ SUB=testcases/CWE78_OS_Command_Injection/s01      # hoặc testcases/CWE78_OS_Command_Injection

# 6.1 Tạo database (CodeQL theo dõi lệnh build)
$ codeql database create ~/codeql-dbs/pilot_cwe78 --language=c-cpp --source-root=$JULIET \
    --command="bash $PWD/data/build_juliet.sh $JULIET $SUB" --overwrite
```
**Kết quả:** dòng `Bien dich xong: X file OK, Y file loi` và `Successfully created database`.
**Nếu Y lớn (>20%):** mở `build_errors.log` (nằm trong `$JULIET`, thư mục CodeQL chạy lệnh build), xem lỗi đầu tiên.

```bash
# 6.2 Chạy truy vấn → SARIF
$ codeql database analyze ~/codeql-dbs/pilot_cwe78 \
    codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls \
    --format=sarif-latest --output=data/raw/pilot_cwe78.sarif --threads=0

# 6.3 SARIF → alerts.jsonl (gán nhãn + ẩn danh + kiểm tra schema)
$ python -m data.sarif_to_alerts --sarif data/raw/pilot_cwe78.sarif --juliet-root $JULIET \
    --out data/pilot/alerts_cwe78_all.jsonl --excluded data/pilot/excluded_cwe78.csv
```
**Kết quả mong đợi:**
```
Da ghi N canh bao -> data/pilot/alerts_cwe78_all.jsonl
  CWE-78   that(1)=  ...  sai(0)=  ...
Bi loai: ...  {'off_target': ..., 'helper_function': ..., ...}
Kiem tra lo nhan: OK
```
**Ghi lại** (gửi Bạn 1, và cho vào `docs/EXPERIMENT_LOG.md`): số cảnh báo thật/sai, các lý do bị loại, các `rule_id` xuất hiện:
```bash
$ python -c "import json,collections;print(collections.Counter(json.loads(l)['rule_id'] for l in open('data/pilot/alerts_cwe78_all.jsonl')))"
$ head -c 1500 data/pilot/alerts_cwe78_all.jsonl     # đọc 1 bản ghi xem code đã ẩn danh chưa
```
**Nếu `that(1)=0` hoặc `sai(0)=0`:** gửi tớ file `excluded_cwe78.csv` và 3 dòng SARIF đầu, có thể cần chỉnh quy tắc.

```bash
# 6.4 Lấy mẫu pilot cân bằng (30 thật + 30 sai)
$ python -m data.sample_pilot --alerts data/pilot/alerts_cwe78_all.jsonl \
    --out data/pilot/alerts_pilot.jsonl --per-label 30

# 6.5 Commit (SARIF bị .gitignore bỏ qua, chỉ đẩy .jsonl)
$ git checkout -b hieu/pilot-cwe78
$ git add data/pilot && git commit -m "data: pilot CWE-78 (60 canh bao)"
$ git push -u origin hieu/pilot-cwe78 && gh pr create --fill && gh pr merge --merge
```
> **Quan trọng:** `data/pilot/pilot_variants.txt` liệt kê các biến thể chức năng dùng để chỉnh prompt. Nhắc Bạn 1: khi chia tập, các biến thể này **bắt buộc vào train** (đã ghi trong `data/split.py`).

---

## Bước 7 – Chạy SLM cấu hình B trên Colab

### 7.1 Chuẩn bị 1 lần
1. GitHub → Settings → Developer settings → **Fine-grained tokens** → Generate: chọn repo `sic-slm-sast`, quyền **Contents: Read and write**. Copy token.
2. Mở https://colab.research.google.com → File → Open notebook → tab **GitHub** → dán link repo → chọn `notebooks/colab_B_infer.ipynb` (nếu repo private, tick *Include private repos* và cấp quyền).
3. Runtime → Change runtime type → **T4 GPU**.
4. Biểu tượng 🔑 (Secrets) bên trái → thêm `GH_TOKEN` = token vừa tạo, bật *Notebook access*.
5. Sửa `GH_USER` trong ô thứ 3.

### 7.2 Chạy lần lượt các ô
| Ô | Làm gì | Kết quả mong đợi |
|---|---|---|
| nvidia-smi | Kiểm GPU | `Tesla T4, 15360 MiB` |
| clone | Tải repo | in 3 commit gần nhất |
| pip install | Cài thư viện | in phiên bản torch/transformers/peft |
| infer | Chạy B trên 60 cảnh báo pilot (lần đầu tải mô hình ~3 GB) | `Xong -> runs/B-pilot-v1.jsonl (cat ngan: 0, loi: 0)` |
| inspect_scores | Xem kết quả | Recall, FPRR, AUPRC, phân bố điểm s |
| meta | Xem `prompt_tokens.p95` | số token phân vị 95% |
| push | Đẩy `runs/` lên GitHub | commit mới trên repo |

Chạy trên máy có GPU riêng thì dùng thẳng lệnh trong notebook:
```bash
$ pip install -r requirements-model.txt
$ python -m model.infer --alerts data/pilot/alerts_pilot.jsonl --config B --run-id B-pilot-v1
$ python -m model.inspect_scores --alerts data/pilot/alerts_pilot.jsonl --preds runs/B-pilot-v1.jsonl
```

---

## Bước 8 – Đọc kết quả và chỉnh prompt

### 8.1 Cách đọc output của `inspect_scores`
```
tau=0.5:  TP=.. FN=.. FP=.. TN=..   Recall=...  FPRR=...  AUPRC=...
Phan bo diem s:
  that: 0.8:### 0.9:##########
  sai : 0.7:#### 0.9:#########
```
| Bạn thấy | Nghĩa là | Thử |
|---|---|---|
| Mọi s đều > 0.9 (hoặc < 0.1) | Mô hình thiên về một đáp án | Đổi thứ tự "REAL or FALSE" → "FALSE or REAL"; nhấn mạnh tiêu chí; xem AUPRC (xếp hạng có tốt không dù lệch) |
| AUPRC ≈ tỷ lệ cảnh báo thật (~0.5) | Điểm s gần như ngẫu nhiên | Kiểm tra prompt có đủ đường đi/hàm; thử bỏ bớt chữ thừa |
| AUPRC cao, recall/FPRR ở τ=0.5 kém | Xếp hạng tốt, chỉ lệch ngưỡng | Bình thường – τ95 sẽ xử lý; không cần chỉnh prompt nhiều |
| `token sinh ra nhieu nhat` không phải REAL/FALSE | Mô hình muốn trả lời dài | Câu cuối prompt cần rõ hơn "exactly one word" |
| `loi_xu_ly > 0` | Lỗi xử lý | Xem `raw_output` trong runs/*.jsonl |

Đọc tay 5 "ca sai tự tin nhất" (`grep <alert_id> data/pilot/alerts_pilot.jsonl`) – đây cũng là tư liệu cho mục *Error analysis* của paper.

### 8.2 Vòng chỉnh prompt (tối đa 3–4 vòng)
1. Sửa `model/prompt.py`, **tăng** `PROMPT_VERSION` (v1 → v2).
2. Chạy lại với `--run-id B-pilot-v2`.
3. Ghi vào `docs/PROMPT_LOG.md`: đổi gì, vì sao, Recall/FPRR/AUPRC trước–sau.
4. Chốt phiên bản có **AUPRC** tốt nhất (không chọn theo τ=0.5).
5. Cập nhật `paper/appendix/prompt.tex` cho khớp bản chốt.

### 8.3 Chốt ngân sách token
Lấy `prompt_tokens.p95` trong `runs/B-pilot-vX.meta.json`, làm tròn lên (ví dụ 1.800 → 2.048). Đặt:
- `--max-input-tokens` khi chạy `infer`,
- `max_seq_len` trong `configs/qlora_v1.yaml`,
- điền con số vào mục Approach của paper.

---

## Checklist cuối tuần 1
- [ ] Repo lên GitHub, 2 bạn đã vào, nhánh `main` có bảo vệ
- [ ] `pytest` qua trên máy cậu
- [ ] CodeQL chạy được; có `data/pilot/alerts_cwe78_all.jsonl` + `alerts_pilot.jsonl`
- [ ] Đã gửi Bạn 1: số liệu pilot, danh sách `rule_id`, các vấn đề gặp phải
- [ ] B chạy được trên Colab; có `runs/B-pilot-v1.*`
- [ ] Prompt chốt (ghi trong PROMPT_LOG), ngân sách token chốt
- [ ] Thử nhanh train QLoRA trên dữ liệu pilot: `--max-steps 20` (xem `notebooks/colab_D_train.ipynb`, đổi đường dẫn train/val sang pilot) để chắc không tràn VRAM

## Lỗi thường gặp
| Lỗi | Cách xử lý |
|---|---|
| `codeql: command not found` | Chưa `source ~/.bashrc` hoặc sai đường dẫn PATH |
| `database create` báo không tìm thấy mã | `--source-root` phải là thư mục gốc Juliet; `$SUB` là đường dẫn tương đối từ đó |
| `No module named data` | Chạy lệnh từ thư mục gốc repo, dạng `python -m data.xxx` |
| Colab `CUDA out of memory` | Giảm `--max-input-tokens`; với train: giảm `per_device_batch_size`, tăng `grad_accum` |
| Colab không clone được | Kiểm tra secret `GH_TOKEN` đã bật Notebook access; token đúng repo |
| `Token dau cua REAL va FALSE trung nhau` | Đổi cặp từ trả lời trong `model/prompt.py` (ví dụ YES/NO) và ghi PROMPT_LOG |

Ghi chú: phần mô hình (`infer.py`, `train_qlora.py`) đã chạy thử trên CPU với một mô hình Qwen2 cỡ tí hon; phần 4-bit/GPU chưa chạy thử nên hãy làm bước `--max-steps 20` trước khi train thật.
