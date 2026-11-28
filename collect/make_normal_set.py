#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
make_normal_set.py — E12 정상 입력 세트 생성  [collect / 안세진]

이슈 #13 5번: E12 정상 입력 늘리기. 오탐이 없는지 본다.
vuln() 은 payload> 에서 read(0, buf[rbp-0x40], 256). 스택 레이아웃:
  buf[rbp-0x40] ... saved rbp[rbp] ... ret[rbp+8]
  → 버퍼에서 saved rbp 까지 0x40 = 64바이트, ret 까지 72바이트.
leave(=mov rsp,rbp; pop rbp) 가 saved rbp 를 복원하므로, ret 을 안 덮어도
saved rbp(64바이트 지점)를 덮으면 쓰레기 rbp 로 복원되어 죽는다.

따라서 진짜 정상 입력은 saved rbp 도 안 건드리는 63바이트 이하다.
(처음엔 ret(72)만 생각해 71·72바이트를 정상으로 봤으나, 수집 결과 SIGSEGV →
 saved rbp 경계를 놓친 입력 설계 오류였다. E12 결과 분석에 기록.)

만드는 입력(collect/inputs/):
  정상(63바이트 이하, saved rbp 안 덮음 → exit:0):
    e12-empty     : 빈 입력 0바이트
    e12-short     : 짧은 문자열 "hi"
    e12-half      : 버퍼 절반 32바이트
    e12-near-rbp  : saved rbp 직전 56바이트
  경계 초과(참고용, saved rbp 덮어 SIGSEGV):
    e12-buf-below : 71바이트  (ret 은 안 덮지만 saved rbp 를 덮음)
    e12-buf-at    : 72바이트  (ret 직전까지)

사용:
  python3 collect/make_normal_set.py
"""
import sys
from pathlib import Path

INPUTS = Path("collect/inputs")
SAVED_RBP = 0x40  # 버퍼에서 saved rbp 까지 = 64바이트


def main():
    INPUTS.mkdir(parents=True, exist_ok=True)
    cases = {
        # 정상: saved rbp(64B) 미만
        "e12-empty": b"",
        "e12-short": b"hi\n",
        "e12-half": b"H" * 32,
        "e12-near-rbp": b"N" * 56,
        # 경계 초과(참고): saved rbp 를 덮어 SIGSEGV
        "e12-buf-below": b"B" * 71,
        "e12-buf-at": b"C" * 72,
    }
    for name, data in cases.items():
        p = INPUTS / f"{name}.txt"
        p.write_bytes(data)
        tag = "정상" if len(data) < 64 else "경계초과(SIGSEGV)"
        print(f"  {name:16s} {len(data):3d}B  [{tag}]")
    print("정상 4개(63B 이하)는 exit:0, 경계초과 2개는 saved rbp 를 덮어 SIGSEGV")
    return 0


if __name__ == "__main__":
    sys.exit(main())
