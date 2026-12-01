"""experiments/sweep.py(14주차 실험 실행기) 검사. 계획 문서(experiments/README.md)와 어긋나지 않는지도 본다."""

import json
from collections import Counter
from pathlib import Path

import pytest

from experiments import sweep

ROOT = Path(__file__).resolve().parents[1]
QUIET = lambda *_: None  # noqa: E731


def test_parse_values():
    assert sweep.parse_values("T", "5-17") == tuple(range(5, 18))
    assert sweep.parse_values("W", "4096, 8192") == (4096, 8192)
    assert sweep.parse_values("cmp", "ge,gt") == ("ge", "gt")
    for var, bad in (("T", "7-5"), ("T", "5,5"), ("T", "0"), ("cmp", "eq"), ("W", " , ")):
        with pytest.raises(ValueError):
            sweep.parse_values(var, bad)


def test_planned_values_match_the_plan():
    """변수·고정값·반복 횟수는 11/29에 정한 값 그대로다(바꾸려면 문서의 '측정 기록'에 사유를 적는다)."""
    assert {e.var: e.values for e in sweep.EXPERIMENTS} == {
        "T": tuple(range(5, 18)),
        "W": (4096, 8192, 16384, 20480),
        "cmp": ("ge", "gt"),
    }
    assert sweep.BASE == {"T": 11, "W": 8192, "cmp": "ge"}
    assert (sweep.REPEAT, sweep.TIME_REPEAT, sweep.WARMUP, sweep.LBR_DEPTH) == (3, 5, 1, 16)
    p = sweep.params_for("T", 7)
    assert (p.threshold, p.window, p.cmp, p.lbr_depth, p.align_check) == (7, 8192, "ge", 16, False)
    assert sweep.params_for("W", 4096).threshold == 11 and sweep.params_for("cmp", "gt").cmp == "gt"


def test_inputs_exist_and_are_written_in_the_plan():
    assert Counter(i.group for i in sweep.INPUTS) == {sweep.NORMAL: 6, sweep.ATTACK: 19, sweep.REF: 8}
    assert len({i.trace for i in sweep.INPUTS}) == len(sweep.INPUTS)
    doc = (ROOT / "experiments" / "README.md").read_text(encoding="utf-8")
    for i in sweep.INPUTS:
        assert (ROOT / i.trace).is_file(), i.trace
        assert f"`{i.trace.removesuffix('.jsonl.gz')}`" in doc, f"계획 문서의 입력 목록에 없음: {i.trace}"


def test_changed_paths():
    out = " M README.md\nR  ropecker/a.py -> src/ropecker/a.py\nD  experiments/results/.gitkeep\n"
    assert sweep.changed_paths(out) == ["README.md", "src/ropecker/a.py", "experiments/results/.gitkeep"]
    assert sweep.changed_paths("") == []


def test_ranges():
    all_t = tuple(range(5, 18))
    assert sweep._ranges([], all_t) == "없음"
    assert sweep._ranges([5, 6, 7, 10], all_t) == "5~7, 10"
    assert sweep._ranges(list(all_t), all_t) == "5~17(전부)"


MINI = tuple(i for i in sweep.INPUTS if i.trace.startswith("traces/synth/"))
EXPS = [
    sweep.Experiment("exp1-T", "T", (10, 11, 12), "실험 1"),
    sweep.Experiment("exp2-W", "W", (4096, 8192), "실험 2"),
    sweep.Experiment("exp3-cmp", "cmp", ("ge", "gt"), "실험 3"),
]


@pytest.fixture(scope="module")
def mini():
    """합성 트레이스 4개(정상 1, 위반 1, 참고인 경계 2)로 작게 돌린 결과."""
    loaded = sweep.load_inputs(MINI)
    results, logs = sweep.measure(EXPS, loaded, repeat=2, time_repeat=3, warmup=1, echo=QUIET)
    return loaded, results, logs


def _rows(res: dict, kind: str, cols: tuple) -> list[dict]:
    return [dict(zip(cols, row)) for row in res[kind]]


def test_mini_sweep_matches_known_verdicts(mini):
    _, results, _ = mini
    bt = {(r["trace"], r["T"]): r for r in _rows(results["exp1-T"], "by_trace", sweep.TRACE_COLS)}
    b11, b10 = "traces/synth/f3-boundary-11.jsonl.gz", "traces/synth/f3-boundary-10.jsonl.gz"
    assert [bt[b11, t]["verdict"] for t in (10, 11, 12)] == ["ROP", "ROP", "정상"]
    assert [bt[b10, t]["verdict"] for t in (10, 11, 12)] == ["ROP", "정상", "정상"]
    f2 = bt["traces/synth/f2-violation.jsonl.gz", 11]
    assert (f2["verdict"], f2["chain_len"], f2["detect_step"], f2["execve_step"], f2["before_execve"]) == ("ROP", 17, 3, 23, 1)
    assert (f2["max_chain"], f2["repeat_same"], f2["all_runs_same"]) == (17, 1, 1)
    f1 = bt["traces/synth/f1-normal.jsonl.gz", 11]
    assert (f1["verdict"], f1["chain_len"], f1["detect_step"], f1["before_execve"]) == ("정상", 0, "", "")

    for s in _rows(results["exp1-T"], "summary", sweep.SUMMARY_COLS):  # 집계는 정상·위반 그룹만 센다
        assert (s["normal_total"], s["normal_false_positive"], s["attack_total"], s["attack_detected"]) == (1, 0, 1, 1)
        assert (s["attack_execve_detected"], s["attack_detected_before_execve"], s["repeat_same"]) == (1, 1, 1)
    assert len(results["exp1-T"]["raw"]) == 3 * len(MINI) * 3  # 조건 3 × 트레이스 4 × 실행 3회(max(2, 3))

    cmp_rows = {(r["trace"], r["cmp"]): r["verdict"] for r in _rows(results["exp3-cmp"], "by_trace", sweep.TRACE_COLS)}
    assert (cmp_rows[b11, "ge"], cmp_rows[b11, "gt"], cmp_rows[b10, "ge"]) == ("ROP", "정상", "정상")


def test_checkpoints_do_not_grow_with_window(mini):
    _, results, _ = mini
    by = {(r["trace"], r["W"]): r["checkpoints_total"] for r in _rows(results["exp2-W"], "by_trace", sweep.TRACE_COLS)}
    for i in MINI:
        assert by[i.trace, 4096] >= by[i.trace, 8192]


def test_write_all_and_compare(mini, tmp_path):
    loaded, results, logs = mini
    protocol = {"repeat": 2, "time_repeat": 3, "warmup": 1, "exclude": "없음", "fixed": dict(sweep.BASE)}
    env = sweep.environment("예비·부분 실행", "uv run python experiments/sweep.py --out x.tmp", "2026-12-02 00:00:00 +0900",
                            loaded, EXPS, protocol, {"commit": "0" * 40, "changed": []})
    env["finished"] = "2026-12-02 00:00:03 +0900"
    sha = sweep.write_all(tmp_path, loaded, results, logs, env)

    files = sweep.deterministic_files(loaded, results)
    assert sha == sweep.digest(files) == (tmp_path / "deterministic.sha256").read_text(encoding="utf-8").strip()
    assert sweep.compare(tmp_path, files, echo=QUIET)
    for name in ("README.md", "env.json", "inputs.csv", "exp1-T/raw.csv", "exp1-T/timing.csv", "exp1-T/run.log",
                 "exp1-T/detect-by-T.svg", "exp2-W/by-trace.csv", "exp3-cmp/summary.csv"):
        assert (tmp_path / name).is_file(), name
    assert not (tmp_path / "exp2-W" / "checkpoints-by-W.svg").exists()  # 대표 정상 트레이스(실제 수집)가 입력에 없으면 안 그린다

    readme = (tmp_path / "README.md").read_text(encoding="utf-8")
    assert [f"표 {n}." in readme for n in range(1, 8)] == [True] * 6 + [False]
    assert "예비·부분 실행" in readme and sha in readme

    # 조건 기록에 개인 PC 정보(컴퓨터 이름, 홈·저장소 절대 경로)를 남기지 않는다
    recorded = json.loads((tmp_path / "env.json").read_text(encoding="utf-8"))
    assert set(recorded["os"]) == {"system", "release", "machine", "platform"}
    for name in ("README.md", "env.json", "exp1-T/run.log"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert str(ROOT) not in text and ROOT.as_posix() not in text and str(Path.home()) not in text, name
    assert sweep._rel(tmp_path) == f"(저장소 밖)/{tmp_path.name}"

    # 판정 하나가 달라지면 '다름'으로 잡는다
    target = tmp_path / "exp1-T" / "by-trace.csv"
    target.write_text(target.read_text(encoding="utf-8").replace("ROP", "정상", 1), encoding="utf-8", newline="\n")
    assert not sweep.compare(tmp_path, files, echo=QUIET)


def test_charts_are_deterministic_text(mini):
    _, results, _ = mini
    a, b = sweep.charts(results), sweep.charts(results)
    assert a == b and set(a) == {"exp1-T/detect-by-T.svg"}
    svg = a["exp1-T/detect-by-T.svg"]
    assert svg.startswith("<svg ") and svg.rstrip().endswith("</svg>") and "<title>T=11: 위반 탐지 1/1</title>" in svg


def test_main_measurement_needs_a_clean_commit(monkeypatch, capsys):
    """본 측정(인자 없이 실행)은 고친 파일이 있거나 git이 없으면 거부하고 아무것도 쓰지 않는다."""
    wrote = []
    monkeypatch.setattr(sweep, "write_all", lambda *a, **k: wrote.append(a))
    monkeypatch.setattr(sweep, "git_state", lambda: {"commit": "0" * 40, "changed": ["src/ropecker/cli.py"]})
    assert sweep.main([]) == 2
    assert "src/ropecker/cli.py" in capsys.readouterr().err
    monkeypatch.setattr(sweep, "git_state", lambda: {"commit": None, "changed": []})
    assert sweep.main([]) == 2
    assert wrote == []


@pytest.mark.parametrize("argv", [["--values", "5"], ["--check", "--var", "T"], ["--repeat", "2"], ["--var", "T", "--values", "9-5"]])
def test_usage_errors(argv, monkeypatch):
    monkeypatch.setattr(sweep, "git_state", lambda: {"commit": "0" * 40, "changed": []})
    with pytest.raises(SystemExit) as e:
        sweep.main(argv)
    assert e.value.code == 2


def test_committed_results_reproduce_here():
    """본 측정 결과(results/w14)가 커밋돼 있으면, 이 환경에서 다시 돌린 결정적 결과가 그것과 같아야 한다.

    CI가 ubuntu·macos·windows에서 돌리므로 다른 환경 재실행 확인을 겸한다.
    """
    if not (ROOT / sweep.MAIN_OUT / "deterministic.sha256").is_file():
        pytest.skip("본 측정 전(results/w14 없음)")
    assert sweep.main(["--check"]) == 0
