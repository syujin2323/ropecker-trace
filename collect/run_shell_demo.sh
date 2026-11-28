#!/usr/bin/env bash
# run_shell_demo.sh — 보호 없을 때 '실제 셸'까지 성공하는 장면을 만든다(이슈 #13 4번).
#   bash collect/run_shell_demo.sh [출력경로]
#   예) bash collect/run_shell_demo.sh traces/real/attack-shell.wsl.attack.txt   # Windows/WSL2 재현본
# 수업 교재용 취약 바이너리 rop_vault(로컬)에 대한 시연이다. 셸 명령은 echo·id·uname
# 같은 무해한 것뿐이고, 네트워크나 다른 프로세스는 건드리지 않는다.
#
# 실행 방식(자동 선택):
#   - 네이티브 amd64 리눅스(WSL2·리눅스 PC·CI)  → 바로 실행(가장 안정적)
#   - 그 밖(맥 arm64 등)                         → Docker --platform linux/amd64 로 실행
#     (맥에서는 Docker Desktop 설정의 "Use Rosetta for x86/amd64 emulation" 을 켜세요.
#      qemu 에뮬레이션이면 execve 전환이 막혀 셸이 안 뜰 수 있습니다.)
# 결과 로그: traces/real/attack-shell.attack.txt
set -euo pipefail
cd "$(dirname "$0")/.."                 # 저장소 루트
OUT="${1:-traces/real/attack-shell.attack.txt}"   # 인자로 출력 경로 지정 가능(기본=macOS/Docker 로그)
LOADER="target/sysroot/lib64/ld-linux-x86-64.so.2"
# git 체크아웃·마운트에서 실행 비트가 빠졌을 때를 대비(로더를 프로그램으로 실행하므로 필요)
chmod +x "$LOADER" target/bin/rop_vault 2>/dev/null || true

have() { command -v "$1" >/dev/null 2>&1; }

ensure_deps() {   # pyelftools·capstone 없으면 설치
  python3 -c 'import elftools, capstone' 2>/dev/null && return 0
  echo "[run_shell_demo] 의존성 설치: pyelftools, capstone"
  python3 -m pip install --quiet --user pyelftools capstone 2>/dev/null && return 0
  python3 -m pip install --quiet pyelftools capstone 2>/dev/null && return 0
  echo "[run_shell_demo] pip 설치 실패. 'sudo apt-get install -y python3-pip' 뒤 다시 실행하세요." >&2
  return 3
}

run_native() {
  echo "[run_shell_demo] 네이티브 amd64 실행"
  ensure_deps
  python3 collect/exploit_shell.py --out "$OUT"
}

run_docker() {
  echo "[run_shell_demo] Docker amd64(python:3.11-slim) 실행"
  docker run --rm --platform linux/amd64 -v "$PWD":/w -w /w python:3.11-slim bash -lc '
    chmod +x target/sysroot/lib64/ld-linux-x86-64.so.2 target/bin/rop_vault 2>/dev/null || true
    pip install --quiet pyelftools capstone
    python3 collect/exploit_shell.py --out "'"$OUT"'"'
}

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64|Linux/amd64)
    run_native ;;
  *)
    if have docker; then
      run_docker
    else
      echo "[run_shell_demo] amd64 리눅스가 아니고 Docker 도 없습니다." >&2
      echo "  → WSL2(amd64) 안에서 실행하거나 Docker Desktop 을 설치하세요." >&2
      exit 2
    fi ;;
esac

echo "----- $OUT -----"
cat "$OUT" 2>/dev/null || echo "(로그가 없습니다 — 위 메시지를 확인하세요)"
