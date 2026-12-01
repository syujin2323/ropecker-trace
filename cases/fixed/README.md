# 11주차 고정 검증 사례 (`cases/fixed/`)

11주차 보고서(11/16 재제출본) 4.5에 적은 정상·위반·경계 사례 3종입니다. 문구와 기대 결과는 [frozen.json](frozen.json)에 그대로 두고 바꾸지 않습니다(과목 고정 규칙). `tests/test_frozen.py`가 내용의 해시로 잠급니다.

| 사례 | 구분 | check id | 기대(코드가 확인하는 값) |
|---|---|---|---|
| F1 | 정상 | `f1-normal` | 판정 정상, 연쇄 ≤ 10, 끝 exit:0 |
| F2 | 위반 | `f2-violation` | 판정 ROP, 연쇄 ≥ 11, gadget 주소 출력 |
| F3 | 경계 | `f3-boundary-11`, `f3-boundary-10` | 연쇄 11은 ROP, 연쇄 10은 정상 |

- 입력 트레이스: `traces/synth/<check id>.jsonl.gz`(합성, 정답 포함)와 `traces/real/<check id>.jsonl.gz`(실제 수집)
- 실행: `uv run pytest tests/test_frozen.py`
- 보호 적용 전·후 비교표: `uv run python scripts/run_cases.py` → `results/w12/compare.md`
- 모호했던 판정 기준을 코드와 출력값으로 정한 내용은 `docs/design.md` 2절에 있습니다.
- 기대와 다른 결과가 나오면 이 파일을 고치지 않고 `cases/extra/`에 반례로 기록합니다.
- 14주차(2026-12-02)에 `cases/frozen.json`에서 이 폴더로 옮겼습니다. 내용은 그대로입니다(해시 동일).
