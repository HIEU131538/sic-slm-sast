#!/usr/bin/env bash
# build_juliet.sh -- lenh build de CodeQL theo doi khi tao database cho Juliet.
#
# Cach dung (CodeQL goi script nay):
#   codeql database create db --language=c-cpp --source-root="$JULIET" \
#     --command="bash data/build_juliet.sh $JULIET [thu_muc_con ...]"
#
#   - Khong truyen thu_muc_con: build ca 4 CWE cua de tai (v1.2: them CWE-122).
#   - Chay thu (pilot): truyen 1 thu muc con, vd  testcases/CWE78_OS_Command_Injection/s01
#
# Bien dich TUNG file .c/.cpp (khong link), bo qua file chi danh cho Windows (ten co "w32"),
# khong dung lai khi 1 file loi; loi ghi vao build_errors.log (o thu muc hien tai).
set -u
JULIET_DIR="${1:?Can truyen thu muc goc Juliet (chua testcases/ va testcasesupport/)}"
shift
SUPPORT="$JULIET_DIR/testcasesupport"
if [ "$#" -gt 0 ]; then
  CWE_DIRS=("$@")
else
  CWE_DIRS=(
    "testcases/CWE78_OS_Command_Injection"
    "testcases/CWE134_Uncontrolled_Format_String"
    "testcases/CWE121_Stack_Based_Buffer_Overflow"
    "testcases/CWE122_Heap_Based_Buffer_Overflow"
  )
fi
: > build_errors.log
n_ok=0; n_err=0
for rel in "${CWE_DIRS[@]}"; do
  d="$JULIET_DIR/$rel"
  [ -d "$d" ] || { echo "Khong thay thu muc: $d" | tee -a build_errors.log; continue; }
  while IFS= read -r -d '' f; do
    case "$f" in *w32*) continue;; esac
    if [[ "$f" == *.cpp ]]; then CC=g++; else CC=gcc; fi
    if $CC -c -w -I "$SUPPORT" -DINCLUDEMAIN -o /dev/null "$f" 2>>build_errors.log; then
      n_ok=$((n_ok+1))
    else
      n_err=$((n_err+1)); echo "LOI: $f" >> build_errors.log
    fi
  done < <(find "$d" -type f \( -name '*.c' -o -name '*.cpp' \) -print0 | sort -z)
done
echo "Bien dich xong: $n_ok file OK, $n_err file loi (xem build_errors.log)"
exit 0
