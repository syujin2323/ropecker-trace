#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
make_normal_set.py — E12 정상 입력 세트 생성  [collect / 안세진]

이슈 #13 5번: E12 정상 입력 늘리기(빈 입력, 버퍼 크기 바로 아래·위). 오탐이
없는지 본다. vuln() 은 payload> 에서 read(0, buf[64], 256). ret(버퍼+72)을
덮지 않는 입력은 정상 복귀 → 연쇄 0, 정상 판정이어야 한다.

만드는 입력(collect/inputs/):
  e12-empty       : 빈 입력(0바이트)
  e12-short       : 짧은 문자열("hi\\n")
  e12-buf-below   : 버퍼 가득 직전(71바이트, ret 직전까지만, 덮지 않음)
  e12-buf-at      : 72바이트(ret 바로 앞까지. 여전히 ret 미변경)

주의: 73바이트 이상이면 ret 하위 바이트를 덮기 시작하므로 정상이 아니다.
      경계를 넘지 않게 72바이트까지만 쓴다(VULN_BUF_TO_RET=72).

사용:
  python3 collect/make_normal_set.py   # inputs/ 에 4개 생성
"""
import sys
from pathlib import Path

try:
    from make_f2_violation import VULN_BUF_TO_RET  # 72
except ImportError:
    VULN_BUF_TO_RET = 72

INPUTS = Path("collect/inputs")


def main():
    INPUTS.mkdir(parents=True, exist_ok=True)
    cases = {
        "e12-empty": b"",
        "e12-short": b"hi\n",
        "e12-buf-below": b"B" * (VULN_BUF_TO_RET - 1),   # 71B
        "e12-buf-at": b"C" * VULN_BUF_TO_RET,            # 72B (ret 직전까지)
    }
    for name, data in cases.items():
        p = INPUTS / f"{name}.txt"
        p.write_bytes(data)
        print(f"  {name:16s} {len(data):3d}B  -> {p}")
    print("모두 ret(버퍼+72)을 덮지 않음 → 정상 복귀, 연쇄 0 기대")
    return 0


if __name__ == "__main__":
    sys.exit(main())
