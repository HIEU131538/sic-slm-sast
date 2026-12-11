#!/usr/bin/env bash
# scan_juliet.sh -- quet 1 (hoac vai) thu muc Juliet bang CodeQL + Flawfinder, roi chuyen ca 2 sang alerts .jsonl
#
# Cach dung (dung o thu muc goc repo, da bat venv, da export JULIET):
#   bash data/scan_juliet.sh <TEN> <thu_muc_con> [thu_muc_con ...]
# Vi du:
#   bash data/scan_juliet.sh cwe121_s01 testcases/CWE121_Stack_Based_Buffer_Overflow/s01
#   bash data/scan_juliet.sh cwe134_all testcases/CWE134_Uncontrolled_Format_String
#
# Ket qua:
#   data/raw/cq_<TEN>.sarif, data/raw/ff_<TEN>.sarif               (SARIF goc, khong commit)
#   data/processed/alerts_cq_<TEN>.jsonl, alerts_ff_<TEN>.jsonl     (alerts theo schema v1.1)
#   data/processed/excluded_cq_<TEN>.csv,  excluded_ff_<TEN>.csv
# Bien moi truong tuy chon: RAM (MB, mac dinh 4000), DB (thu muc database, mac dinh ~/codeql-dbs), KEEP_DB=1 (giu database)
set -euo pipefail
NAME="${1:?Can TEN, vd cwe121_s01}"; shift
[ "$#" -gt 0 ] || { echo "Can it nhat 1 thu muc con, vd testcases/CWE121_Stack_Based_Buffer_Overflow/s01"; exit 1; }
: "${JULIET:?Chua export JULIET}"
DB="${DB:-$HOME/codeql-dbs}"; RAM="${RAM:-4000}"
mkdir -p data/raw data/processed "$DB"

echo "== [1/4] CodeQL: tao database ($NAME)"
codeql database create "$DB/$NAME" --language=c-cpp --source-root="$JULIET" \
  --command="bash $PWD/data/build_juliet.sh $JULIET $*" --overwrite 2>&1 | grep -E "Bien dich xong|Successfully|ERROR" || true

echo "== [2/4] CodeQL: phan tich"
codeql database analyze "$DB/$NAME" codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls \
  --format=sarif-latest --output="data/raw/cq_$NAME.sarif" --threads=0 --ram="$RAM" 2>&1 | tail -1
[ "${KEEP_DB:-0}" = "1" ] || rm -rf "$DB/$NAME"

echo "== [3/4] Flawfinder"
( cd "$JULIET" && flawfinder --sarif --quiet "$@" ) > "data/raw/ff_$NAME.sarif"

echo "== [4/4] Chuyen SARIF -> alerts"
for T in cq ff; do
  echo "-- $T"
  python -m data.sarif_to_alerts --sarif "data/raw/${T}_$NAME.sarif" --juliet-root "$JULIET" \
    --out "data/processed/alerts_${T}_$NAME.jsonl" --excluded "data/processed/excluded_${T}_$NAME.csv"
done
