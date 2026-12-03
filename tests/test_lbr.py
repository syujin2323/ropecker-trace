"""past 레인 계약 예시: LBR 흉내(간접 분기만 기록)."""

from pathlib import Path

import pytest

from ropecker import trace as trace_io
from ropecker import window as window_mod
from ropecker.gadgetdb import GadgetDB
from ropecker.image import Image
from ropecker.lbr import branches, lbr_at
from ropecker.model import INDIRECT_KINDS, Branch, Insn, Params, Step, Trace
from ropecker.past import past_chain
from tests.fakes import FakeImage

ROOT = Path(__file__).resolve().parents[1]


def test_branches_records_only_taken_indirect():
    insns = {
        0x10: Insn(1, "other", "nop"),
        0x11: Insn(1, "ret", "ret"),
        0x50: Insn(1, "other", "nop"),
        0x51: Insn(2, "jmp", "jmp 0x60"),  # 직접 분기는 LBR 필터에서 뺀다
        0x60: Insn(1, "other", "nop"),
    }
    tr = Trace(header={}, steps=[Step(a) for a in (0x10, 0x11, 0x50, 0x51, 0x60)], end={"end": "exit", "code": 0})
    assert branches(tr, FakeImage(insns)) == [Branch(step=1, src=0x11, dst=0x50, kind="ret")]


def test_lbr_at_keeps_most_recent_depth_before_step():
    brs = [Branch(i, i, i + 100, "ret") for i in range(20)]
    assert [b.step for b in lbr_at(brs, step=18, depth=16)] == list(range(2, 18))


# ---------------------------------------------------------------- 논문 정의와의 대조
# 논문 V-C(2)는 LBR 항목마다 ① 출발지가 간접 분기인지 ② 목적지가 gadget인지를 최신 항목부터 확인한다.
# 논문의 LBR에는 직접 분기도 들어가지만 우리 LBR 흉내는 간접 분기만 남긴다. gadget 안에는 직접 분기가
# 없으므로(design.md 1절) 연쇄가 이어지는 동안에는 직접 분기 항목이 끼어들 수 없고, 두 방식의 과거 연쇄
# 길이는 같아야 한다. 실제 수집 트레이스와 직접 분기가 든 합성 트레이스로 확인한다.
PAPER_LBR_TRACES = (
    "traces/real/f1-normal.jsonl.gz",
    "traces/real/f2-violation.jsonl.gz",
    "traces/extra/e8-glue-same-page.jsonl.gz",
    "traces/extra/e8-glue-cross-page.jsonl.gz",
)


def _taken_branches(tr, img):
    """실제로 일어난 모든 분기(직접 분기 포함)를 (스텝, 종류, 목적지)로. 조건 분기는 뛴 것만."""
    out = []
    steps = tr.steps
    for i in range(len(steps) - 1):
        ins = img.insn(steps[i].pc)
        nxt = steps[i + 1].pc
        if ins.kind in INDIRECT_KINDS or ins.kind in ("jmp", "call"):
            out.append((i, ins.kind, nxt))
        elif ins.kind == "jcc" and nxt != steps[i].pc + ins.size:
            out.append((i, ins.kind, nxt))
    return out


def _paper_past_len(taken, step, db, depth=16):
    recent = [b for b in taken if b[0] < step][-depth:]
    n = 0
    for _, kind, dst in reversed(recent):
        if kind not in INDIRECT_KINDS or db.at(dst) is None:
            break
        n += 1
    return n


@pytest.mark.parametrize("rel", PAPER_LBR_TRACES)
def test_indirect_only_lbr_gives_same_past_chain_as_paper_definition(rel):
    path = ROOT / rel
    if not path.exists():
        pytest.skip(f"트레이스 없음: {rel}")
    tr = trace_io.load(path)
    img = Image.from_header(tr.header, root=ROOT)
    db = GadgetDB.open(img, ROOT / "data" / "gadgets")
    brs = branches(tr, img)
    taken = _taken_branches(tr, img)
    assert any(kind not in INDIRECT_KINDS for _, kind, _ in taken), (
        "직접 분기가 없는 트레이스는 대조가 되지 않는다"
    )

    risky = Params().risky_syscalls
    checked = 0
    for size in (4096, 8192, 16384, 20480):
        for step, _reason in window_mod.checkpoints(tr, size, risky):
            ours = len(past_chain(lbr_at(brs, step, 16), db)[0])
            assert ours == _paper_past_len(taken, step, db), f"W={size} 스텝 {step}"
            checked += 1
    assert checked > 0
