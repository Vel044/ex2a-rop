#!/usr/bin/env bash
# 一键复现全部 7 道题，日志写到 evidence/verify_all.log
set -uo pipefail
ulimit -c 0 2>/dev/null || true
cd "$(dirname "$0")/.."
mkdir -p evidence
LOG=evidence/verify_all.log
: > "$LOG"

run() {
  local name="$1" cmd="$2"
  echo "################ $name ################" | tee -a "$LOG"
  echo "\$ $cmd" | tee -a "$LOG"
  # shellcheck disable=SC2086
  eval "$cmd" 2>&1 | grep -vE "terminfo|Terminal features|Receiving all data" | tee -a "$LOG" | tail -6
  echo | tee -a "$LOG"
}

# ret2shellcode 需要"数据段可执行"的等价副本，缺了就先生成
if [ ! -f challenges/ret2shellcode/ret2shellcode_exec ]; then
  python3 scripts/make_data_exec.py challenges/ret2shellcode/ret2shellcode \
      challenges/ret2shellcode/ret2shellcode_exec | tee -a "$LOG"
fi

python3 scripts/check_env.py 2>&1 | tee -a "$LOG"
run "ret2text"     "python3 exploits/ret2text.py PROVE=1"
run "ret2shellcode" "python3 exploits/ret2shellcode.py PROVE=1"
run "ret2syscall"  "python3 exploits/ret2syscall.py PROVE=1"
run "ret2libc1"    "python3 exploits/ret2libc1.py PROVE=1"
run "ret2libc2"    "python3 exploits/ret2libc2.py PROVE=1"
run "ret2libc3"    "python3 exploits/ret2libc3.py PROVE=1"
run "ret2dlresolve" "python3 exploits/ret2dlresolve.py PROVE=1"

echo "==== 汇总 ===="| tee -a "$LOG"
grep -c "__PWNED_" "$LOG" | xargs -I{} echo "成功的题目数量: {} / 7" | tee -a "$LOG"
