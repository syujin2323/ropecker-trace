# 14주차 실험 재실행 기록

본 측정(`results/w14/`)을 다른 환경에서 다시 돌려 판정·연쇄·스텝·체크포인트 수가 같은지 확인한 기록입니다. 분석 시간은 환경마다 달라 비교하지 않습니다([experiments/README.md](../../experiments/README.md)).

## 실험 재실행 (`--check`)

`uv run python experiments/sweep.py --check`를 실행하면 마지막에 이 표에 붙여 넣을 한 줄이 나옵니다. `(이름)`만 고쳐서 한 줄 추가해 주세요.
Windows 11은 환경 칸이 `Windows-10-10.0.2xxxx…`처럼 나올 수 있습니다(Python 3.11의 표기, 빌드 번호 22000 이상이 Windows 11). 그럴 때는 `Windows 11`로 고쳐 적어 주세요.

| 날짜 | 누가 | 환경 | 커밋 | 결정적 결과 지문 | 기준과 같은가 |
|---|---|---|---|---|---|
| 2026-12-02 | 송유진 | macOS-27.2.1-arm64-arm-64bit, Python 3.11.15 | `e74bce6` | `9961e3653034` | 기준(본 측정) |
| 2026-12-03 | 김수영 | Windows 10 (Windows-10-10.0.19045-SP0), Python 3.11.0 | `3378d1d` (직접 실행은 PR #31의 `f606bc7`, 코드와 결과 파일은 같음) | `9961e3653034` | 같음 |
| 2026-12-03 | 안세진 | Windows 11 (10.0.26200), Python 3.11.18 | `3378d1d` | `9961e3653034` | 같음 |

- CI(ubuntu·macos·windows)에서는 `tests/test_sweep.py`의 `test_committed_results_reproduce_here`가 같은 비교를 합니다.

## 새 폴더에 clone해 README대로 실행

README의 '빠른 시작'부터 순서대로 실행하고 한 줄 추가해 주세요. 되면 ✅, 안 되면 ❌와 비고에 오류 출력을 적습니다.

| 날짜 | 누가 | 환경 | 커밋 | `uv sync` | `uv run pytest` | 한 줄 실행 | `run_cases.py` | `sweep.py --check` | 비고 |
|---|---|---|---|---|---|---|---|---|---|
| 2026-12-03 | 안세진 | Windows 11 (10.0.26200), Python 3.11.18 | `3378d1d` | ✅ | ✅ | ✅ | ✅ | ✅ | 179 passed (30.06s), 한 줄 실행 종료 코드 1/0, 고정 사례 8/8 일치, 결정적 결과 지문 `9961e3653034` 일치 |
