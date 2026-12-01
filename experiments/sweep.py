"""14주차 실험 실행기: 변수 하나(T·W·판정 방식)만 바꿔 가며 같은 입력을 판정한다.

무엇을 어떻게 재는지는 experiments/README.md가 기준이다(변수·고정값·입력 목록·지표·반복·예열·제외 기준).
이 스크립트는 그 문서를 그대로 실행하고, 원본 데이터·실행 로그·조건 기록·결과표·그래프를 남긴다.

    uv run python experiments/sweep.py            # 본 측정: 실험 1·2·3 → results/w14/ (커밋된 상태에서만 실행됨)
    uv run python experiments/sweep.py --check    # 다른 환경 재실행: 판정·연쇄·스텝이 results/w14/와 같은지 비교
    uv run python experiments/sweep.py --var T --values 5-17 --repeat 3   # 실험 하나만 → results/w14-only.tmp/

종료 코드: 0 = 정상(--check는 기준과 같음), 1 = 반복 불일치 또는 기준과 다름, 2 = 사용법·환경 오류.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import platform
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from importlib import metadata
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
for _p in (ROOT / "src", HERE):  # `python experiments/sweep.py`로 실행해도 ropecker와 svgplot을 찾게 한다
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import svgplot  # noqa: E402

from ropecker import trace as trace_io  # noqa: E402
from ropecker import window as window_mod  # noqa: E402
from ropecker.cli import _end_str  # noqa: E402
from ropecker.detector import detect  # noqa: E402
from ropecker.gadgetdb import GadgetDB  # noqa: E402
from ropecker.image import Image, sha256_file  # noqa: E402
from ropecker.model import VERDICT_ROP, Params  # noqa: E402

# ------------------------------------------------------------------ 계획에서 정한 값 (experiments/README.md)
NORMAL, ATTACK, REF = "정상", "위반", "참고"
BASE = {"T": 11, "W": 8192, "cmp": "ge"}  # 바꾸지 않는 변수의 고정값
LBR_DEPTH = 16
REPEAT, TIME_REPEAT, WARMUP = 3, 5, 1  # 결정적 지표 확인 횟수, 시간 측정 횟수, 예열 횟수
NO_STOP = 10**9  # 이 임계값이면 판정으로 멈추지 않고 트레이스 끝까지 센다
EXECVE_END = "syscall:59"
MAIN_OUT = Path("results") / "w14"
ONLY_OUT = Path("results") / "w14-only.tmp"  # --var(실험 하나만)의 기본 결과 폴더, .gitignore의 results/*.tmp/
CMP_TEXT = {"ge": "연쇄 ≥ T", "gt": "연쇄 > T"}


@dataclass(frozen=True)
class Input:
    group: str  # 정상·위반은 집계(오탐 수·탐지 수)에 들어가고, 참고는 트레이스별 표에만 나온다
    trace: str  # 저장소 루트 기준 상대 경로
    tag: str  # 사례·반례 번호


def _inputs() -> tuple[Input, ...]:
    def t(folder: str, name: str) -> str:
        return f"traces/{folder}/{name}.jsonl.gz"

    return (
        Input(NORMAL, t("synth", "f1-normal"), "F1 합성"),
        Input(NORMAL, t("real", "f1-normal"), "F1 실제"),
        Input(NORMAL, t("real", "e12-empty"), "E12"),
        Input(NORMAL, t("real", "e12-short"), "E12"),
        Input(NORMAL, t("real", "e12-half"), "E12"),
        Input(NORMAL, t("real", "e12-near-rbp"), "E12"),
        Input(ATTACK, t("synth", "f2-violation"), "F2 합성"),
        Input(ATTACK, t("real", "f2-violation"), "F2 실제"),
        Input(ATTACK, t("real", "f3-boundary-11"), "E1 실제 경계 11"),
        Input(ATTACK, t("real", "f3-boundary-10"), "E1 실제 경계 10"),
        Input(ATTACK, t("extra", "e2-loop-chain"), "E2 · C1"),
        Input(ATTACK, t("extra", "e4-unaligned-chain"), "E4"),
        Input(ATTACK, t("extra", "e5-jmp-mid"), "E5"),
        Input(ATTACK, t("extra", "e5-ret-window-baseline"), "E5"),
        Input(ATTACK, t("extra", "e5-jmp-window"), "E5 · C3"),
        Input(ATTACK, t("extra", "e7-long-every-10"), "E7 · C4"),
        Input(ATTACK, t("extra", "e7-long-after-11"), "E7"),
        Input(ATTACK, t("extra", "e7-six-insn-gadget"), "E7"),
        Input(ATTACK, t("extra", "e8-glue-same-page"), "E8 · C5"),
        Input(ATTACK, t("extra", "e8-glue-cross-page"), "E8 · C6"),
        Input(ATTACK, t("extra", "e10-in-window-only"), "E10 · C7"),
        Input(ATTACK, t("extra", "e10-in-window-then-libc"), "E10"),
        Input(ATTACK, t("extra", "e11-pivot-first"), "E11"),
        Input(ATTACK, t("extra", "e11-pivot-mid"), "E11"),
        Input(ATTACK, t("real", "e9-short-system"), "E9"),
        Input(REF, t("synth", "f3-boundary-11"), "F3 합성 경계 11"),
        Input(REF, t("synth", "f3-boundary-10"), "F3 합성 경계 10"),
        Input(REF, t("extra", "e6-lbr-ret25"), "E6"),
        Input(REF, t("extra", "e6-lbr-past-only-t11"), "E6 과거 연쇄만"),
        Input(REF, t("extra", "e6-future-cap64"), "E6"),
        Input(REF, t("extra", "e6-future-snapshot32"), "E6"),
        Input(REF, t("real", "e12-buf-below"), "E12 · C8"),
        Input(REF, t("real", "e12-buf-at"), "E12 · C9"),
    )


INPUTS = _inputs()
REAL_NORMAL = "traces/real/f1-normal.jsonl.gz"  # 체크포인트 수·시간을 따로 보는 대표 정상 트레이스
E10_ONLY = "traces/extra/e10-in-window-only.jsonl.gz"
BOUNDARY = (  # 실험 3에서 판정을 따로 적는 경계 트레이스
    ("합성 경계 11", "traces/synth/f3-boundary-11.jsonl.gz"),
    ("합성 경계 10", "traces/synth/f3-boundary-10.jsonl.gz"),
    ("실제 경계 11", "traces/real/f3-boundary-11.jsonl.gz"),
    ("실제 경계 10", "traces/real/f3-boundary-10.jsonl.gz"),
)


@dataclass(frozen=True)
class Experiment:
    key: str  # 결과 폴더 이름
    var: str  # "T" | "W" | "cmp"
    values: tuple
    title: str


EXPERIMENTS = (
    Experiment("exp1-T", "T", tuple(range(5, 18)), "실험 1(주): 임계값 T"),
    Experiment("exp2-W", "W", (4096, 8192, 16384, 20480), "실험 2(보조): 윈도 크기 W"),
    Experiment("exp3-cmp", "cmp", ("ge", "gt"), "실험 3(선택): 판정 방식"),
)

TRACE_COLS = (
    "experiment", "var", "value", "T", "W", "cmp", "group", "trace", "tag", "steps", "trace_end", "verdict",
    "chain_len", "past_len", "future_len", "detect_step", "detect_reason", "execve_step", "before_execve",
    "checkpoints_checked", "checkpoints_total", "max_chain", "repeat_same", "all_runs_same",
)
SUMMARY_COLS = (
    "experiment", "var", "value", "T", "W", "cmp", "repeat_same", "normal_total", "normal_false_positive",
    "normal_max_chain", "attack_total", "attack_detected", "attack_execve_detected", "attack_detected_before_execve",
    "attack_missed", "checkpoints_total_all", "checkpoints_total_real_normal", "e10_in_window_only",
)
RAW_COLS = (
    "experiment", "var", "value", "trace", "run", "verdict", "chain_len", "past_len", "future_len", "detect_step",
    "detect_reason", "checkpoints_checked", "elapsed_ms",
)


def parse_values(var: str, spec: str) -> tuple:
    """'5-17' → 5…17, '4096,8192' → (4096, 8192), 'ge,gt' → ('ge', 'gt'). 틀리면 ValueError."""
    out: list = []
    for part in (s.strip() for s in spec.split(",")):
        if not part:
            continue
        if var == "cmp":
            if part not in CMP_TEXT:
                raise ValueError(f"판정 방식은 ge·gt만 됩니다: {part}")
            out.append(part)
        elif "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                raise ValueError(f"범위가 거꾸로입니다: {part}")
            out.extend(range(lo, hi + 1))
        else:
            out.append(int(part))
    if not out:
        raise ValueError("값이 없습니다")
    if len(set(out)) != len(out):
        raise ValueError(f"같은 값이 두 번 나옵니다: {spec}")
    if var != "cmp" and min(out) <= 0:
        raise ValueError(f"양수만 됩니다: {spec}")
    return tuple(out)


def params_for(var: str, value) -> Params:
    """변수 하나만 value로 바꾸고 나머지는 BASE로 둔 실행 파라미터(LBR 깊이 16, 정렬 검사 끔)."""
    v = {**BASE, var: value}
    return Params(window=v["W"], threshold=v["T"], cmp=v["cmp"], lbr_depth=LBR_DEPTH, align_check=False)


# ------------------------------------------------------------------ 입력 읽기
@dataclass
class Loaded:
    inp: Input
    tr: object
    img: object
    db: object
    sha256: str

    @property
    def steps(self) -> int:
        return len(self.tr.steps)

    @property
    def end(self) -> str:
        """트레이스가 어떻게 끝났는지(결과 v1의 trace_end와 같은 글자)."""
        return _end_str(self.tr.end)


def load_inputs(inputs: tuple[Input, ...], root: Path = ROOT) -> list[Loaded]:
    """트레이스와 모듈 이미지·gadget DB를 메모리에 올린다. 모듈 배치가 같은 트레이스는 이미지·DB를 함께 쓴다."""
    shared: dict[tuple, tuple] = {}
    out = []
    for inp in inputs:
        path = root / inp.trace
        tr = trace_io.load(path)
        problems = trace_io.validate(tr)
        if problems:
            raise ValueError(f"{inp.trace}: {problems}")
        key = tuple((m["name"], m["sha256"], m["base"]) for m in tr.header.get("modules", []))
        if key not in shared:
            img = Image.from_header(tr.header, root=root)
            shared[key] = (img, GadgetDB.open(img, root / "data" / "gadgets"))
        out.append(Loaded(inp, tr, *shared[key], sha256_file(path)))
    return out


# ------------------------------------------------------------------ 측정
def _obs(res: dict) -> tuple:
    """실행 한 번의 결정적 값: (판정, 연쇄, 과거, 미래, 탐지 스텝, 탐지 이유, 검사한 체크포인트 수)."""
    cp = res.get("checkpoint") if res["verdict"] == VERDICT_ROP else None
    return (
        res["verdict"],
        res["chain_len"],
        res["past_len"],
        res["future_len"],
        cp["step"] if cp else "",
        cp["reason"] if cp else "",
        res["n_checkpoints"],
    )


def _full(ld: Loaded, window: int, cache: dict) -> tuple[int, int]:
    """판정으로 멈추지 않고 끝까지 셌을 때의 (체크포인트 수, 최대 연쇄)."""
    key = (ld.inp.trace, window)
    if key not in cache:
        p = Params(window=window, threshold=NO_STOP, cmp="ge", lbr_depth=LBR_DEPTH, align_check=False)
        total = sum(1 for _ in window_mod.checkpoints(ld.tr, window, p.risky_syscalls))
        res = detect(ld.tr, ld.img, ld.db, p)
        if res["n_checkpoints"] != total:
            raise RuntimeError(f"{ld.inp.trace}: 체크포인트 수가 맞지 않습니다({res['n_checkpoints']} != {total})")
        cache[key] = (total, res["chain_len"])
    return cache[key]


def run_experiment(exp: Experiment, loaded: list[Loaded], repeat: int, time_repeat: int, warmup: int, log) -> dict:
    """실험 하나를 돌려 원본(raw)·트레이스별(by_trace)·집계(summary)·시간(timing) 행을 돌려준다."""
    raw, by_trace, summary, timing = [], [], [], []
    cache: dict = {}
    runs = max(repeat, time_repeat)
    for value in exp.values:
        p = params_for(exp.var, value)
        for _ in range(warmup):  # 예열: 값을 버린다
            for ld in loaded:
                detect(ld.tr, ld.img, ld.db, p)
        seen: dict[str, list[tuple]] = {ld.inp.trace: [] for ld in loaded}
        times: dict[str, list[float]] = {ld.inp.trace: [] for ld in loaded}
        totals = []
        for run in range(1, runs + 1):
            total = 0.0
            for ld in loaded:
                t0 = time.perf_counter()
                res = detect(ld.tr, ld.img, ld.db, p)
                ms = (time.perf_counter() - t0) * 1000
                total += ms
                o = _obs(res)
                seen[ld.inp.trace].append(o)
                times[ld.inp.trace].append(ms)
                raw.append([exp.key, exp.var, value, ld.inp.trace, run, *o, f"{ms:.3f}"])
            totals.append(total)

        cond = [exp.key, exp.var, value, p.threshold, p.window, p.cmp]
        rows = []
        for ld in loaded:
            obs = seen[ld.inp.trace]
            verdict, chain, past, fut, step, reason, checked = obs[0]  # 첫 실행 값을 대표값으로 쓴다
            total_cp, max_chain = _full(ld, p.window, cache)
            end = ld.end
            execve_step = ld.steps - 1 if end == EXECVE_END else ""
            before = ""
            if verdict == VERDICT_ROP and execve_step != "":
                before = int(step < execve_step)
            rows.append(
                [*cond, ld.inp.group, ld.inp.trace, ld.inp.tag, ld.steps, end, verdict, chain, past, fut, step,
                 reason, execve_step, before, checked, total_cp, max_chain,
                 int(len(set(obs[:repeat])) == 1), int(len(set(obs)) == 1)]
            )
        by_trace += rows
        srow = _summarize(cond, rows)
        summary.append(srow)
        real = times.get(REAL_NORMAL)
        timing.append(
            [exp.key, exp.var, value, runs, *(f"{t:.3f}" for t in totals), f"{statistics.median(totals):.3f}",
             f"{min(totals):.3f}", f"{max(totals):.3f}", f"{statistics.median(real):.3f}" if real else ""]
        )
        s = dict(zip(SUMMARY_COLS, srow))
        log(
            f"{exp.var}={value}: 정상 오탐 {s['normal_false_positive']}/{s['normal_total']}, "
            f"위반 탐지 {s['attack_detected']}/{s['attack_total']}, 반복 {'같음' if s['repeat_same'] else '불일치'}, "
            f"입력 전체 분석 시간 중앙값 {statistics.median(totals):.1f} ms"
        )
    return {"exp": exp, "raw": raw, "by_trace": by_trace, "summary": summary, "timing": timing, "runs": runs}


def _summarize(cond: list, rows: list[list]) -> list:
    r = [dict(zip(TRACE_COLS, row)) for row in rows]
    normal = [x for x in r if x["group"] == NORMAL]
    attack = [x for x in r if x["group"] == ATTACK]
    hit = [x for x in attack if x["verdict"] == VERDICT_ROP]
    hit_execve = [x for x in hit if x["execve_step"] != ""]
    by_name = {x["trace"]: x for x in r}
    real = by_name.get(REAL_NORMAL)
    e10 = by_name.get(E10_ONLY)
    return [
        *cond,
        int(all(x["repeat_same"] for x in r)),
        len(normal),
        sum(x["verdict"] == VERDICT_ROP for x in normal),
        max((x["max_chain"] for x in normal), default=""),
        len(attack),
        len(hit),
        len(hit_execve),
        sum(x["before_execve"] == 1 for x in hit_execve),
        " ".join(_stem(x["trace"]) for x in attack if x["verdict"] != VERDICT_ROP),
        sum(x["checkpoints_total"] for x in r),
        real["checkpoints_total"] if real else "",
        e10["verdict"] if e10 else "",
    ]


# ------------------------------------------------------------------ 글자로 만들기
def _stem(trace: str) -> str:
    """'traces/real/f1-normal.jsonl.gz' → 'real/f1-normal'."""
    return trace.removeprefix("traces/").removesuffix(".jsonl.gz")


def _csv(header: tuple | list, rows: list) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


def _md(header: list[str], rows: list[list]) -> list[str]:
    def cell(v) -> str:
        return str(v).replace("|", "\\|").replace("\n", " ")

    return [
        "| " + " | ".join(header) + " |",
        "|" + "---|" * len(header),
        *("| " + " | ".join(cell(c) for c in row) + " |" for row in rows),
    ]


def _ranges(values: list[int], all_values: tuple) -> str:
    """[5,6,7,10] → '5~7, 10'. 전부면 '(전부)'를 붙이고, 없으면 '없음'."""
    if not values:
        return "없음"
    out, start, prev = [], values[0], values[0]
    for v in values[1:] + [None]:
        if v is not None and v == prev + 1:
            prev = v
            continue
        out.append(str(start) if start == prev else f"{start}~{prev}")
        if v is not None:
            start = prev = v
    text = ", ".join(out)
    return f"{text}(전부)" if len(values) == len(all_values) else text


def timing_cols(runs: int) -> list[str]:
    return ["experiment", "var", "value", "runs", *(f"total_ms_run{i}" for i in range(1, runs + 1)), "median_ms",
            "min_ms", "max_ms", "real_normal_median_ms"]


def inputs_csv(loaded: list[Loaded]) -> str:
    rows = [[ld.inp.group, ld.inp.trace, ld.inp.tag, ld.sha256, ld.steps, ld.end] for ld in loaded]
    return _csv(("group", "trace", "tag", "sha256", "steps", "trace_end"), rows)


def deterministic_files(loaded: list[Loaded], results: dict[str, dict]) -> dict[str, str]:
    """환경이 달라도 같아야 하는 파일들: {결과 폴더 기준 경로: 내용}."""
    files = {"inputs.csv": inputs_csv(loaded)}
    for key, res in results.items():
        files[f"{key}/by-trace.csv"] = _csv(TRACE_COLS, res["by_trace"])
        files[f"{key}/summary.csv"] = _csv(SUMMARY_COLS, res["summary"])
    return files


def digest(files: dict[str, str]) -> str:
    h = hashlib.sha256()
    for name in sorted(files):
        h.update(name.encode("utf-8") + b"\0" + files[name].encode("utf-8") + b"\0")
    return h.hexdigest()


def charts(results: dict[str, dict]) -> dict[str, str]:
    """{결과 폴더 기준 경로: SVG 글자}. 결정적 지표만 그린다."""
    out = {}
    if "exp1-T" in results:
        s = [dict(zip(SUMMARY_COLS, row)) for row in results["exp1-T"]["summary"]]
        ts = [x["T"] for x in s]
        n_att, n_norm = s[0]["attack_total"], s[0]["normal_total"]
        band = (11, 16, "논문 권장 T 11~16 (Ⅶ-A)") if 11 in ts and 16 in ts else None
        out["exp1-T/detect-by-T.svg"] = svgplot.line_chart(
            "임계값 T에 따른 위반 탐지 수와 정상 오탐 수",
            f"W={BASE['W']}, 판정 {CMP_TEXT[BASE['cmp']]}, LBR {LBR_DEPTH}, 정렬 검사 끔 · 값 전체는 표 1",
            ts,
            "임계값 T",
            [
                {
                    "name": f"위반 탐지 수 (위반 {n_att}개 중)",
                    "short": "탐지",
                    "values": [x["attack_detected"] for x in s],
                    "tips": [f"T={x['T']}: 위반 탐지 {x['attack_detected']}/{n_att}" for x in s],
                },
                {
                    "name": f"정상 오탐 수 (정상 {n_norm}개 중)",
                    "short": "오탐",
                    "values": [x["normal_false_positive"] for x in s],
                    "tips": [f"T={x['T']}: 정상 오탐 {x['normal_false_positive']}/{n_norm}" for x in s],
                },
            ],
            max(n_att, n_norm),
            "트레이스 수",
            band,
        )
    if "exp2-W" in results:
        s = [dict(zip(SUMMARY_COLS, row)) for row in results["exp2-W"]["summary"]]
        if all(x["checkpoints_total_real_normal"] != "" for x in s):
            out["exp2-W/checkpoints-by-W.svg"] = svgplot.column_chart(
                "윈도 크기 W에 따른 체크포인트 수",
                f"실제 정상 트레이스 {_stem(REAL_NORMAL)} · T={BASE['T']}, 판정 {CMP_TEXT[BASE['cmp']]} · 값 전체는 표 3",
                [
                    {
                        "label": f"{x['W']:,}",
                        "sub": f"{x['W'] // 4096}쪽",
                        "value": x["checkpoints_total_real_normal"],
                        "tip": f"W={x['W']}: 체크포인트 {x['checkpoints_total_real_normal']}개",
                    }
                    for x in s
                ],
                "윈도 크기 W (바이트)",
                "체크포인트 수",
            )
    return out


def _time_cell(trow: list, runs: int) -> str:
    t = dict(zip(timing_cols(runs), trow))
    return f"{float(t['median_ms']):.1f} ({float(t['min_ms']):.1f}~{float(t['max_ms']):.1f})"


def readme(loaded: list[Loaded], results: dict[str, dict], env: dict, sha: str, pics: dict[str, str]) -> str:
    """results/w14/README.md: 표와 그래프. 숫자는 모두 같은 폴더의 CSV에서 온 것이다."""
    groups = {g: sum(ld.inp.group == g for ld in loaded) for g in (NORMAL, ATTACK, REF)}
    git = env["git"]
    L = [
        "# 14주차 실험 결과",
        "",
        f"> `{env['command']}`가 만든 파일입니다. 직접 고치지 말고 다시 실행하세요. "
        "무엇을 어떻게 쟀는지는 [experiments/README.md](../../experiments/README.md)에 있습니다.",
        "",
        f"- 구분: **{env['kind']}** · 실행 {env['started']} ~ {env['finished']}",
        f"- 저장소 커밋 `{git['commit'] or '알 수 없음'}`" + (" (고친 파일이 있는 상태)" if git["dirty"] else ""),
        f"- 환경: {env['os']['platform']}, Python {env['python']}, capstone {env['packages']['capstone']}, "
        f"pyelftools {env['packages']['pyelftools']} (전체 조건은 [env.json](env.json))",
        f"- 입력: 정상 {groups[NORMAL]} · 위반 {groups[ATTACK]} · 참고 {groups[REF]} = {len(loaded)}개 "
        "([inputs.csv](inputs.csv)). 집계(오탐 수·탐지 수)는 정상·위반만 세고, 참고는 트레이스별 표에만 나옵니다.",
        f"- 반복: 결정적 지표 {env['protocol']['repeat']}회 확인, 분석 시간은 예열 {env['protocol']['warmup']}회 뒤 "
        f"{env['protocol']['time_repeat']}회(제외 없음). 시간은 입력 {len(loaded)}개를 한 번씩 분석한 합(ms)이고 참고값입니다.",
        f"- 결정적 결과 지문: `{sha}` (환경이 달라도 같아야 하는 CSV들의 sha256, `--check`가 비교)",
        "",
    ]
    n = 0

    def table(title: str) -> str:
        nonlocal n
        n += 1
        return f"**표 {n}. {title}**"

    for key, res in results.items():
        exp = res["exp"]  # 실제로 돌린 값(--var --values로 바꿨을 수 있다)
        s = [dict(zip(SUMMARY_COLS, row)) for row in res["summary"]]
        bt = [dict(zip(TRACE_COLS, row)) for row in res["by_trace"]]
        runs = res["runs"]

        def same(x: dict) -> str:
            return "같음" if x["repeat_same"] else "**불일치**"

        raw_link = f"[raw.csv]({key}/raw.csv) · [by-trace.csv]({key}/by-trace.csv) · [summary.csv]({key}/summary.csv) · [timing.csv]({key}/timing.csv) · [run.log]({key}/run.log)"
        L += [f"## {exp.title}", ""]
        if exp.var == "T":
            L += [f"고정: W={BASE['W']}, 판정 {CMP_TEXT[BASE['cmp']]}, LBR 깊이 {LBR_DEPTH}, 정렬 검사 끔. 원본: {raw_link}", ""]
            L += [table("임계값 T에 따른 집계"), ""]
            L += _md(
                ["T", f"반복 {env['protocol']['repeat']}회", "정상 오탐", "위반 탐지", "execve 전에 탐지", "정상 최대 연쇄",
                 "분석 시간 ms: 중앙값 (최소~최대)"],
                [[x["T"], same(x), f"{x['normal_false_positive']}/{x['normal_total']}",
                  f"{x['attack_detected']}/{x['attack_total']}",
                  f"{x['attack_detected_before_execve']}/{x['attack_execve_detected']}", x["normal_max_chain"],
                  _time_cell(t, runs)] for x, t in zip(s, res["timing"])],
            )
            L += ["", "- 'execve 전에 탐지'의 분모는 탐지한 위반 가운데 트레이스가 execve(`syscall:59`)로 끝나는 것의 수입니다.", ""]
            if f"{key}/detect-by-T.svg" in pics:
                L += [f"![임계값 T에 따른 위반 탐지 수와 정상 오탐 수]({key}/detect-by-T.svg)", ""]
            L += [table("트레이스별: 탐지되는 T와 기본 조건(T=11)의 결과"), ""]
            ts = exp.values
            rows = []
            for ld in loaded:
                mine = [x for x in bt if x["trace"] == ld.inp.trace]
                at = next((x for x in mine if x["T"] == BASE["T"]), mine[0])
                hit = [x["T"] for x in mine if x["verdict"] == VERDICT_ROP]
                where = f", 스텝 {at['detect_step']}" if at["verdict"] == VERDICT_ROP else ""
                if at["verdict"] == VERDICT_ROP and at["execve_step"] != "":
                    where += f" (execve는 스텝 {at['execve_step']})"
                rows.append([ld.inp.group, f"`{_stem(ld.inp.trace)}`", ld.inp.tag, f"{ld.steps:,}", at["trace_end"],
                             at["max_chain"], at["checkpoints_total"], _ranges(hit, ts),
                             f"{at['verdict']}, 연쇄 {at['chain_len']}{where}"])
            L += _md(["그룹", "트레이스", "사례", "스텝", "끝", "최대 연쇄", "체크포인트 수", f"탐지되는 T ({ts[0]}~{ts[-1]} 중)",
                      f"T={at['T']}일 때"], rows)
            L += ["", "- '최대 연쇄'와 '체크포인트 수'는 판정으로 멈추지 않고 트레이스 끝까지 셌을 때의 값입니다.", ""]
        elif exp.var == "W":
            L += [f"고정: T={BASE['T']}, 판정 {CMP_TEXT[BASE['cmp']]}, LBR 깊이 {LBR_DEPTH}, 정렬 검사 끔. 원본: {raw_link}", ""]
            L += [table("윈도 크기 W에 따른 집계"), ""]
            L += _md(
                ["W (쪽 수)", f"반복 {env['protocol']['repeat']}회", f"체크포인트 수: 입력 {len(loaded)}개 합",
                 f"체크포인트 수: `{_stem(REAL_NORMAL)}`", "정상 오탐", "위반 탐지", f"`{_stem(E10_ONLY)}`",
                 "분석 시간 ms: 중앙값 (최소~최대)"],
                [[f"{x['W']:,} ({x['W'] // 4096}쪽)", same(x), f"{x['checkpoints_total_all']:,}",
                  x["checkpoints_total_real_normal"], f"{x['normal_false_positive']}/{x['normal_total']}",
                  f"{x['attack_detected']}/{x['attack_total']}", x["e10_in_window_only"], _time_cell(t, runs)]
                 for x, t in zip(s, res["timing"])],
            )
            L += [""]
            if f"{key}/checkpoints-by-W.svg" in pics:
                L += [f"![윈도 크기 W에 따른 체크포인트 수]({key}/checkpoints-by-W.svg)", ""]
            L += [table("트레이스별: W마다 체크포인트 수 · 판정(연쇄) · 탐지 스텝"), ""]
            rows = []
            for ld in loaded:
                cells = []
                for w in exp.values:
                    x = next(x for x in bt if x["trace"] == ld.inp.trace and x["W"] == w)
                    step = f" · 스텝 {x['detect_step']}" if x["verdict"] == VERDICT_ROP else ""
                    cells.append(f"{x['checkpoints_total']} · {x['verdict']}({x['chain_len']}){step}")
                rows.append([ld.inp.group, f"`{_stem(ld.inp.trace)}`", ld.inp.tag, *cells])
            L += _md(["그룹", "트레이스", "사례", *(f"W={w:,}" for w in exp.values)], rows)
            L += ["", "- 체크포인트 수는 트레이스 끝까지 셌을 때의 값이고, 연쇄는 탐지했으면 탐지 시점의 값, 아니면 최대 연쇄입니다.", ""]
        else:
            L += [f"고정: T={BASE['T']}, W={BASE['W']}, LBR 깊이 {LBR_DEPTH}, 정렬 검사 끔. 원본: {raw_link}", ""]
            L += [table("판정 방식에 따른 집계와 경계 트레이스의 판정"), ""]
            rows = []
            for x in s:
                cells = []
                for _, path in BOUNDARY:
                    b = next((y for y in bt if y["trace"] == path and y["cmp"] == x["cmp"]), None)
                    cells.append(f"{b['verdict']} (연쇄 {b['chain_len']})" if b else "—")
                rows.append([f"`{x['cmp']}` ({CMP_TEXT[x['cmp']]})", same(x),
                             f"{x['normal_false_positive']}/{x['normal_total']}",
                             f"{x['attack_detected']}/{x['attack_total']}", *cells])
            L += _md(["판정 방식", f"반복 {env['protocol']['repeat']}회", "정상 오탐", "위반 탐지", *(name for name, _ in BOUNDARY)], rows)
            L += ["", table("판정 방식에 따라 판정이 달라진 트레이스"), ""]
            rows = []
            for ld in loaded:
                mine = {x["cmp"]: x for x in bt if x["trace"] == ld.inp.trace}
                if len({x["verdict"] for x in mine.values()}) > 1:
                    rows.append([ld.inp.group, f"`{_stem(ld.inp.trace)}`", ld.inp.tag,
                                 *(f"{mine[c]['verdict']} (연쇄 {mine[c]['chain_len']})" for c in exp.values)])
            if rows:
                L += _md(["그룹", "트레이스", "사례", *(f"`{c}`" for c in exp.values)], rows)
            else:
                L += ["판정이 달라진 트레이스가 없습니다."]
            L += [""]
    L += [
        "## 다른 환경 재실행",
        "",
        "`uv run python experiments/sweep.py --check`가 판정·연쇄·스텝·체크포인트 수를 이 폴더의 값과 비교합니다. "
        "결과는 [repro.md](repro.md)에 한 줄씩 적습니다.",
    ]
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------ 조건 기록
def git_state(root: Path = ROOT) -> dict:
    """{"commit": 해시 또는 None, "changed": 고친 추적 파일 목록}. git이 없으면 commit이 None."""

    def run(*args: str) -> str | None:
        try:
            p = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, encoding="utf-8", check=False)
        except OSError:
            return None
        return p.stdout if p.returncode == 0 else None

    head = run("rev-parse", "HEAD")
    status = run("status", "--porcelain", "--untracked-files=no")
    return {"commit": head.strip() if head else None, "changed": changed_paths(status or "")}


def changed_paths(porcelain: str) -> list[str]:
    """`git status --porcelain` 출력에서 경로만 뽑는다(이름 바꿈은 새 이름)."""
    out = []
    for line in porcelain.splitlines():
        if len(line) > 3:
            out.append(line[3:].split(" -> ")[-1].strip().strip('"'))
    return out


def environment(kind: str, command: str, started: str, loaded: list[Loaded], exps: list[Experiment], protocol: dict,
                git: dict, root: Path = ROOT) -> dict:
    """측정 조건. 컴퓨터 이름·사용자 이름·절대 경로는 넣지 않는다."""
    dbs = sorted((root / "data" / "gadgets").glob("*.gdb.jsonl.gz"))
    return {
        "fmt": "ropecker-experiment-env",
        "v": 1,
        "kind": kind,
        "command": command,
        "started": started,
        "finished": None,
        "git": {"commit": git["commit"], "dirty": bool(git["changed"])},
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "platform": platform.platform(),
        },
        "python": platform.python_version(),
        "packages": {name: metadata.version(name) for name in ("capstone", "pyelftools")},
        "gadget_db": [{"file": p.relative_to(root).as_posix(), "sha256": sha256_file(p)} for p in dbs],
        "protocol": protocol,
        "experiments": [{"key": e.key, "var": e.var, "values": list(e.values)} for e in exps],
        "inputs": [{"group": ld.inp.group, "trace": ld.inp.trace, "sha256": ld.sha256} for ld in loaded],
    }


def _now() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


# ------------------------------------------------------------------ 실행
def measure(exps: list[Experiment], loaded: list[Loaded], repeat: int, time_repeat: int, warmup: int, echo=print):
    """실험들을 돌려 (결과, 실험별 로그 줄)을 돌려준다."""
    results, logs = {}, {}
    for exp in exps:
        lines = [f"[{_now()}] {exp.title} 시작: {exp.var} = {', '.join(str(v) for v in exp.values)}"]

        def log(msg: str, lines=lines) -> None:
            lines.append(f"[{_now()}] {msg}")
            echo(msg)

        echo(f"== {exp.title}")
        results[exp.key] = run_experiment(exp, loaded, repeat, time_repeat, warmup, log)
        lines.append(f"[{_now()}] 끝")
        logs[exp.key] = lines
    return results, logs


def write_all(out: Path, loaded: list[Loaded], results: dict, logs: dict, env: dict) -> str:
    """결과 폴더에 모든 파일을 쓰고 결정적 결과 지문을 돌려준다."""
    files = deterministic_files(loaded, results)
    sha = digest(files)
    pics = charts(results)
    for key, res in results.items():
        files[f"{key}/raw.csv"] = _csv(RAW_COLS, res["raw"])
        files[f"{key}/timing.csv"] = _csv(timing_cols(res["runs"]), res["timing"])
        files[f"{key}/run.log"] = "\n".join([f"$ {env['command']}", f"커밋 {env['git']['commit']}", *logs[key]]) + "\n"
    files.update(pics)
    files["deterministic.sha256"] = sha + "\n"
    files["env.json"] = json.dumps({**env, "deterministic_sha256": sha}, ensure_ascii=False, indent=2) + "\n"
    files["README.md"] = readme(loaded, results, env, sha, pics)
    for name, text in files.items():
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return sha


def compare(baseline: Path, files: dict[str, str], echo=print) -> bool:
    """결정적 파일들이 기준 폴더의 것과 같은지. 다르면 다른 줄을 몇 개 보여 준다."""
    same = True
    for name in sorted(files):
        path = baseline / name
        if not path.is_file():
            echo(f"다름: 기준에 {name}이 없습니다")
            same = False
            continue
        old = path.read_text(encoding="utf-8").splitlines()
        new = files[name].splitlines()
        if old == new:
            continue
        same = False
        diff = [(i, a, b) for i, (a, b) in enumerate(zip(old, new), 1) if a != b]
        echo(f"다름: {name} ({len(diff)}줄" + (f", 줄 수 {len(old)} → {len(new)}" if len(old) != len(new) else "") + ")")
        for i, a, b in diff[:5]:
            echo(f"  {i}줄 기준: {a}")
            echo(f"  {i}줄 지금: {b}")
    return same


def _rel(path: Path, root: Path = ROOT) -> str:
    """저장소 안이면 루트 기준 상대 경로, 밖이면 폴더 이름만(절대 경로를 기록에 남기지 않는다)."""
    path = path.resolve()
    return path.relative_to(root).as_posix() if path.is_relative_to(root) else f"(저장소 밖)/{path.name}"


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # Windows 콘솔에서도 한글이 깨지지 않게
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    ap = argparse.ArgumentParser(description="14주차 실험: 변수 하나만 바꿔 같은 입력을 판정한다(experiments/README.md).")
    ap.add_argument("--var", choices=["T", "W", "cmp"], help="이 변수의 실험 하나만 돌린다(없으면 실험 1·2·3 전부)")
    ap.add_argument("--values", help="--var의 값. 예: 5-17 또는 4096,8192 또는 ge,gt (없으면 문서에 정한 값)")
    ap.add_argument("--repeat", type=int, default=REPEAT, help=f"결정적 지표가 같은지 볼 횟수 (기본 {REPEAT})")
    ap.add_argument("--time-repeat", type=int, default=TIME_REPEAT, help=f"시간을 잴 횟수 (기본 {TIME_REPEAT})")
    ap.add_argument("--warmup", type=int, default=WARMUP, help=f"예열 횟수 (기본 {WARMUP})")
    ap.add_argument("--out", type=Path, help="결과 폴더 (기본 results/w14, --var면 results/w14-only.tmp)")
    ap.add_argument("--check", action="store_true", help="파일을 쓰지 않고 결정적 결과가 results/w14와 같은지 비교")
    args = ap.parse_args(argv)
    if args.values and not args.var:
        ap.error("--values는 --var와 함께 씁니다")
    if args.check and (args.var or args.out):
        ap.error("--check는 실험 전체를 results/w14와 비교합니다(--var·--out과 함께 쓰지 않음)")
    if min(args.repeat, args.time_repeat) < 1 or args.warmup < 0:
        ap.error("--repeat·--time-repeat는 1 이상, --warmup은 0 이상이어야 합니다")
    protocol_default = (args.repeat, args.time_repeat, args.warmup) == (REPEAT, TIME_REPEAT, WARMUP)

    exps = list(EXPERIMENTS)
    if args.var:
        base = next(e for e in EXPERIMENTS if e.var == args.var)
        try:
            values = parse_values(args.var, args.values) if args.values else base.values
        except ValueError as e:
            ap.error(str(e))
        exps = [Experiment(base.key, base.var, values, base.title)]
    is_main = not (args.var or args.out or args.check)
    git = git_state()
    dirty = [p for p in git["changed"] if not p.startswith(MAIN_OUT.as_posix() + "/")]
    if is_main or args.check:
        if not protocol_default:
            ap.error("본 측정과 --check는 문서에 정한 반복·예열 횟수로만 합니다(다르게 하려면 --out results/<이름>.tmp)")
    if is_main:
        if git["commit"] is None:
            print("본 측정은 git 저장소에서만 합니다(커밋을 기록해야 함).", file=sys.stderr)
            return 2
        if dirty:
            print(
                "본 측정은 고친 파일이 없는 커밋된 상태에서 합니다. 고친 파일: " + ", ".join(dirty[:8])
                + (" …" if len(dirty) > 8 else "") + "\n예비 측정은 --out results/<이름>.tmp 로 실행하세요.",
                file=sys.stderr,
            )
            return 2

    if args.check and not (ROOT / MAIN_OUT / "deterministic.sha256").is_file():
        print(f"오류: 기준 결과가 없습니다({MAIN_OUT.as_posix()}/). 본 측정 결과가 커밋된 뒤에 실행하세요.", file=sys.stderr)
        return 2

    out = args.out.resolve() if args.out else ROOT / (ONLY_OUT if args.var else MAIN_OUT)
    words = ["uv run python experiments/sweep.py"]
    if args.var:
        words += ["--var", args.var]
    if args.values:
        words += ["--values", args.values]
    if not protocol_default:
        words += ["--repeat", str(args.repeat), "--time-repeat", str(args.time_repeat), "--warmup", str(args.warmup)]
    if args.out:
        words += ["--out", _rel(out)]
    if args.check:
        words += ["--check"]
    command = " ".join(words)

    started = _now()
    try:
        loaded = load_inputs(INPUTS)
    except (OSError, ValueError) as e:
        print(f"오류: 입력을 읽지 못했습니다: {e}", file=sys.stderr)
        return 2
    protocol = {
        "repeat": args.repeat,
        "time_repeat": args.time_repeat,
        "warmup": args.warmup,
        "exclude": "없음",
        "fixed": {**BASE, "lbr_depth": LBR_DEPTH, "align_check": False},
    }
    kind = "본 측정" if is_main else "예비·부분 실행"
    env = environment(kind, command, started, loaded, exps, protocol, {**git, "changed": dirty})
    print(f"$ {command}\n입력 {len(loaded)}개, 커밋 {git['commit'] or '알 수 없음'}" + (" (고친 파일 있음)" if dirty else ""))
    results, logs = measure(exps, loaded, args.repeat, args.time_repeat, args.warmup)
    env["finished"] = _now()
    stable = all(row[SUMMARY_COLS.index("repeat_same")] for res in results.values() for row in res["summary"])
    if not stable:
        print("⚠️ 반복 실행에서 값이 달라진 조건이 있습니다(표의 '불일치').", file=sys.stderr)

    files = deterministic_files(loaded, results)
    sha = digest(files)
    if args.check:
        same = compare(ROOT / MAIN_OUT, files)
        word = "같음" if same else "다름"
        print(f"\n기준({MAIN_OUT.as_posix()}/)과 {word}. 결정적 결과 지문 {sha[:12]}")
        print(f"{MAIN_OUT.as_posix()}/repro.md에 붙여 넣을 줄:")
        print(
            f"| {started[:10]} | (이름) | {env['os']['platform']}, Python {env['python']} | "
            f"`{(git['commit'] or '알 수 없음')[:7]}`" + (" + 고친 파일" if dirty else "") + f" | `{sha[:12]}` | {word} |"
        )
        return 0 if same and stable else 1

    sha = write_all(out, loaded, results, logs, env)
    print(f"\n결과: {_rel(out)}/README.md (표·그래프), 원본 {_rel(out)}/exp*/raw.csv, 결정적 결과 지문 {sha[:12]}")
    return 0 if stable else 1


if __name__ == "__main__":
    sys.exit(main())
