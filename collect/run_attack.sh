#!/usr/bin/env bash
# run_attack.sh — 추적 없이 공격을 실행해 '보호 없을 때 성공하는 장면'을 남긴다.
#   bash collect/run_attack.sh <입력 이름>
# collect/inputs/<이름>.txt 를 표준 입력으로 rop_vault 를 qemu 로 그냥 실행한다
# (gdb 추적 없음 = 보호 없음). ROP 체인이 execve("/bin/sh")에 성공하면 셸이
# 같은 stdin 의 남은 명령을 실행하고, 그 출력이 공격 성공의 증거가 된다.
# 출력은 traces/real/<이름>.attack.txt 에 남긴다.
#
# run.sh 와 같은 시작 상태(env -i, -seed 1, -L target/sysroot)를 쓰되
# gdbstub(-g)과 gdb 를 빼서 '그냥 실행'한다.
set -euo pipefail
NAME="${1:?사용법: bash collect/run_attack.sh <입력 이름>}"
IN="collect/inputs/${NAME}.txt"
OUT="traces/real/${NAME}.attack.txt"
[ -f "$IN" ] || { echo "입력 파일 없음: $IN" >&2; exit 2; }
mkdir -p "$(dirname "$OUT")"

echo "[run_attack] 추적 없이 실행(보호 없음): $IN" >&2
# 셸이 execve 로 뜨므로 종료 코드가 0이 아닐 수 있다(set -e 영향 제거).
set +e
env -i qemu-x86_64 -seed 1 -L target/sysroot target/bin/rop_vault main < "$IN" \
  > "$OUT" 2>&1
RC=$?
set -e
echo "[run_attack] 종료 코드 $RC, 출력 → $OUT" >&2
echo "----- $OUT -----"
cat "$OUT"
