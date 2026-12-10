"""[Ban 2 viet - tuan 2] Loc Big-Vul -> data/bigvul/candidates.csv + bang thong ke du an.

Dac ta: docs/02_TheViec_Ban2_DanhGia_Demo.md, muc "Big-Vul (B1)".

Dau vao : file CSV Big-Vul (tai tu README cua repo ZeoVan/MSR_20_Code_Vulnerability_CSV_Dataset)
Dau ra  : data/bigvul/candidates.csv voi DUNG cac cot (data/bigvul_to_alerts.py doc file nay):
            project, repo_url, commit_id, cve_id, cwe_id, func_before, lines_before
          data/bigvul/project_stats.csv: project, n_vuln_funcs, n_commits, cwe_ids, repo_url
Quy tac : chi giu ham co vul == 1 va CWE thuoc {119, 120, 121, 122, 131, 787, 805, 78, 134};
          repo_url lay tu cot link commit (vd https://github.com/<owner>/<repo>/commit/<sha>
          -> https://github.com/<owner>/<repo>);
          ten cot trong file goc co the khac (co dau cach, hoa thuong): in df.columns ra truoc roi anh xa.
Lenh    : python -m data.bigvul_filter --csv <duong-dan-bigvul.csv> --out-dir data/bigvul
"""


def main():
    raise NotImplementedError("Chua viet - xem docs/02_TheViec_Ban2_DanhGia_Demo.md muc Big-Vul (B1)")


if __name__ == "__main__":
    main()
