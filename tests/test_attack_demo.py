"""공격 시연(이슈 #13 4번)의 체인 계산을 정적으로 검증한다.

x86-64 를 실행하지 않는다(어느 OS·CI 에서나 됨). ELF 를 읽어 오프셋을 구하고,
leak→base 계산과 체인 바이트가 검증된 payload(attack-full.txt)와 맞는지 본다.
"""
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "collect"))

import exploit_shell as X  # noqa: E402

LIBC = ROOT / "target/sysroot/lib/x86_64-linux-gnu/libc.so.6"
QEMU_BASE = 0x4000843000          # qemu -seed 1 기준(검증된 attack-full 과 같음)
QEMU_ANCHOR = 0x4000a5e780        # 그 환경에서 프로그램이 출력한 _IO_2_1_stdout_


def test_leak_to_base():
    off = X.libc_offsets(LIBC)
    assert QEMU_ANCHOR - off["_IO_2_1_stdout_"] == QEMU_BASE


def test_chain_is_exactly_read_size():
    off = X.libc_offsets(LIBC)
    for align in (0, 1):
        assert len(X.build_system_chain(QEMU_BASE, off, align)) == X.READ_N == 0x100


def test_addresses_match_verified_payload():
    """pop_rdi·'/bin/sh' 주소가 검증된 attack-full.txt 와 같다(주소 계산이 옳다는 증거)."""
    off = X.libc_offsets(LIBC)
    full = (ROOT / "collect/inputs/attack-full.txt").read_bytes()
    assert struct.pack("<Q", QEMU_BASE + off["pop_rdi"]) in full
    assert struct.pack("<Q", X.TRUSTED_CMD) in full


def test_shell_cmds_are_harmless():
    for tok in (b"rm ", b"mv ", b"dd ", b"curl", b"wget", b"nc ", b"chmod", b"reboot", b">"):
        assert tok not in X.SHELL_CMDS


def test_selftest_runs():
    import os
    cwd = os.getcwd()
    os.chdir(ROOT)
    try:
        assert X.selftest() == 0
    finally:
        os.chdir(cwd)
