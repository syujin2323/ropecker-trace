# 최종 보고서 (원고) — ROPecker의 gadget 연쇄 탐지를 실행 트레이스로 재현

> 이 파일이 최종 보고서의 원고입니다. 각자 **자기 이름이 붙은 칸**을 채워 PR로 올리면, 팀장이 취합해 `report/final_report.pdf`로 만듭니다(W14 체크리스트 이슈).
> 칸마다 있는 "쓸 것·재료·분량" 안내와 이 인용 상자는 취합할 때 지웁니다.

**논문:** Cheng et al., *ROPecker: A Generic and Practical Approach for Defending Against ROP Attacks*, NDSS 2014

**팀:** 6조 — 송유진(팀장, 기반·CLI·비교 실행기·실험 스크립트), 심형섭(과거 연쇄·통합 판정), 김종훈(gadget DB), 안세진(트레이스 수집), 김수영(윈도·미래 연쇄)

**저장소:** github.com/syujin2323/ropecker-trace (기준 커밋: `(팀장, 제출 때)`) · **사용 AI:** Claude (Anthropic), 사람별 모델은 3절

## 쓰는 법

- 자기 칸의 `(여기에 작성)`을 지우고 씁니다. 다른 사람 칸은 고치지 않습니다(PR 충돌 방지). 다른 칸에 고칠 점이 보이면 PR 설명에 적어 주세요.
- **핵심 문장마다 근거 경로를 괄호로 붙입니다**(14주차 자료 10쪽). 저장소 안의 입력·로그·표 가운데 하나면 됩니다.
  - ✗ "보호 기법이 공격을 잘 막았다."
  - ✓ "실제 위반 트레이스는 보호 전에는 execve에 도달하고, 보호 후에는 스텝 8422에서 연쇄 18로 중단된다(`results/w12/compare.md`)."
- 숫자는 `results/` 안의 파일에서 그대로 옮깁니다. 14주차 실험 수치는 **본 측정 결과 `results/w14/README.md`의 표 번호**로 인용합니다(예비 측정 값은 쓰지 않습니다).
- 주간보고서 문장을 다시 써도 됩니다(`docs/weekly/w12.md`, `docs/weekly/w13.md`). 해당 없는 항목은 비워 두어도 됩니다.
- AI가 쓴 초안은 직접 확인한 뒤에 넣고, 3절에 AI가 쓴 부분과 직접 확인한 부분을 나눠 적습니다.
- 분량은 자유지만 칸마다 한두 문단이나 표 하나면 충분합니다.

## 1. 문제와 핵심 아이디어 `(송유진)`

- **쓸 것:** 논문이 다루는 보안 문제(ROP), 기존 방어의 한계, ROPecker의 핵심 해결 방식(sliding window로 검사 시점을 줄이고, 그 시점에 과거 연쇄 + 미래 연쇄를 세어 임계값과 비교)
- **재료:** 11주차 보고서의 논문 요약, `docs/design.md` 1절(용어 정의)

(여기에 작성)

## 2. 구현과 설계

### 2.1 전체 구조 `(송유진)`

- **쓸 것:** 입력(실행 트레이스) → 체크포인트 → 과거·미래 연쇄 → 판정 → 출력의 흐름 그림, 모듈 사이의 계약(`src/ropecker/model.py`), 한 줄 실행 명령과 종료 코드
- **재료:** `docs/design.md`, `README.md` '한 줄 실행', `docs/weekly/w12.md` 1절

(여기에 작성)

### 2.2 대상 프로그램과 트레이스 수집 `(안세진)`

- **쓸 것:** 무엇을 입력으로 받는가(대상 `rop_vault`, 트레이스 v1의 내용), 어떻게 모으는가(qemu-user gdbstub + gdb Python API, 한 명령씩 실행), 같은 입력이면 같은 파일이 나오게 한 방법(`env -i`, `-seed 1`), 위험 syscall에서 수집을 멈추는 이유
- **재료:** `collect/README.md`, `collect/gdb_trace.py`, `target/README.md`, `docs/design.md` 3·7절, `results/w12/repro.md`

(여기에 작성)

### 2.3 gadget DB `(김종훈)`

- **쓸 것:** 입력(ELF 실행 세그먼트)·처리(모든 바이트 오프셋에서 명령 6개 이하, 직접 분기 없이 간접 분기로 끝나는 조각)·출력(주소, 명령 수, sd·adv, 정렬 여부), 모듈별 gadget 수, ROPgadget과의 교차검증
- **재료:** `src/ropecker/gadgetdb.py`, `src/ropecker/image.py`의 `classify`, `data/gadgets/`, `docs/design.md` 4절, `cases/extra/E4-unaligned.json`

**입력·처리·출력.** 입력은 모듈 ELF(rop_vault, 샘플 libc, ld-linux)의 실행 가능한 PT_LOAD 세그먼트다. 코드 섹션의 **모든 바이트 오프셋**에서 명령을 한 번씩만 디코드하고, 끝에서 앞으로 이어 붙이는 동적 계획법으로 "직접 분기(jmp·jcc·call·loop 계열) 없이 간접 분기(ret·jmp*·call*)로 끝나는 명령 6개 이하" 조각을 모두 찾는다. libc는 약 50초가 걸리고 같은 입력이면 같은 바이트가 나온다(`src/ropecker/gadgetdb.py`, 형식은 `docs/design.md` 4절). 논문 Ⅵ-A의 IG 데이터베이스에 해당한다.
출력은 gadget마다 주소(`off`)·명령 수·끝 분기 종류(`ret`/`jmp_ind`/`call_ind`)·`sd`(gadget 시작 rsp에서 ret 슬롯까지)·`adv`(실행 뒤 rsp 변화량)·정렬 여부(`aligned`)·명령 문자열이다. `sd`·`adv`는 ret gadget만, 그것도 rsp 변화를 정적으로 알 수 있을 때만 계산하고(push·pop·`add/sub rsp, imm` 등) 스택 피벗(`leave`, `pop rsp`)처럼 알 수 없으면 null로 둔다. 논문 Table II의 "need emulation"에 해당하고, 미래 연쇄는 null을 만나면 거기서 멈춘다.

| 모듈 | 전체 | ret | jmp* | call* | sd·adv를 아는 gadget | 정렬(명령 경계) | 비정렬 |
|---|---|---|---|---|---|---|---|
| rop_vault | 157 | 69 | 67 | 21 | 59 | 69 | 88 |
| libc.so.6 | 113,634 | 88,036 | 16,033 | 9,565 | 75,238 | 33,258 | 80,376 |
| ld-linux-x86-64.so.2 | 10,572 | 7,101 | 1,047 | 2,424 | 5,859 | 2,842 | 7,730 |

(`data/gadgets/*.gdb.jsonl.gz`를 읽어 센 값이다.) libc의 gadget 중 70%가 비정렬이라, 선형 디스어셈블로 찾는 도구는 대부분을 놓치고 공격자는 이를 쓸 수 있다. 그래서 정렬 여부는 기록만 하고 걸러내지 않으며, 판정에 쓸지는 `--align-check` 옵션으로 고른다(`cases/extra/E4-unaligned.json`: 비정렬 gadget만 이은 연쇄 12개는 기본 설정에서 연쇄 12, `--align-check`에서 연쇄 1로 탐지된다).
**교차검증.** 같은 rop_vault를 `ROPgadget --all --depth 90`(ROPgadget의 depth는 명령 수가 아니라 바이트 수다)으로 찾은 결과와 주소 집합을 대조하는 `compare_ropgadget`을 만들었다. ROPgadget이 찾은 gadget은 모두 우리 DB에 있다(공통 84개, ROPgadget에만 있는 것 0). 우리 DB에만 있는 73개는 모두 `[rip+…]` 간접 분기(PLT 스텁, `_start`)로 끝나는 조각이라 ROPgadget이 내지 않는 유형이다(`cases/extra/unit/test_e4_unaligned.py`, `docs/counterexamples.md` C2). 시간 때문에 libc 전체 대조는 하지 않았다.

### 2.4 과거 연쇄와 통합 판정 `(심형섭)`

- **쓸 것:** LBR 흉내(최근 간접 분기 16개)에서 과거 연쇄를 세는 방법, 체크포인트마다 과거 + 미래를 더해 판정하고 처음 ROP가 나온 곳에서 멈추는 흐름, 결과에 남기는 값(연쇄 길이, gadget 주소, 체크포인트별 로그)
- **재료:** `src/ropecker/lbr.py`, `src/ropecker/past.py`, `src/ropecker/detector.py`, `docs/design.md` 1·5절

(여기에 작성)

### 2.5 윈도와 미래 연쇄 `(김수영)`

- **쓸 것:** 윈도(최근 실행한 코드 페이지 W/4096개, LRU)와 검사 시점 두 가지(윈도 밖 페이지 진입, 위험 syscall), 스택 스냅샷으로 ret gadget을 따라가는 미래 연쇄와 멈추는 조건(jmp·call gadget, rsp 변화를 모르는 gadget, 스냅샷 32 qword)
- **재료:** `src/ropecker/window.py`, `src/ropecker/future.py`, `docs/design.md` 1절, `cases/extra/E5-jmp-gadget.json`

(여기에 작성)

### 2.6 사용 도구와 검증 방식 `(송유진)`

- **쓸 것:** Python 3.11·capstone·pyelftools·uv, pytest와 CI 3개 OS, 고정 사례를 해시로 잠근 방법, 비교 실행기와 실험 스크립트
- **재료:** `README.md` '실행 환경', `tests/test_frozen.py`, `scripts/run_cases.py`, `experiments/sweep.py`

(여기에 작성)

## 3. AI 활용 과정과 어려웠던 점 `(각자 한 칸 → 송유진 취합)`

- **쓸 것(칸마다 3~6문장):** AI에 맡긴 일 / 결과를 확인한 방법(원문 어느 절과 대조했는지, 어떤 입력으로 돌려 봤는지) / AI가 틀렸거나 고친 사례 하나 / 막힌 지점과 해결 과정(해결하지 못했으면 현재 상태)
- **재료:** `docs/ai-log.md`의 자기 행, 자기 PR의 'AI 활용 기록' 칸
- ✓ 예: "AI 초안의 판정 조건을 원문 Ⅴ-C와 대조해 고치고 경계 입력(연쇄 11·10)으로 확인했다(`tests/test_frozen.py`)."

**송유진 (Claude Opus 5.5·Fable 5.2):** (여기에 작성)

**심형섭:** (여기에 작성)

**김종훈 (Claude Opus 5.5·Sonnet 5.5):** AI에게 gadget DB 생성기·조회기(12주차)와 13주차 E2·E3·E4 사례, 버그 수정, `compare_ropgadget` 구현을 맡겼다. AI가 쓴 것은 코드, 사례 파일, 단위 테스트, 이 보고서 2.3·4.2·5.2절의 초안이고, 직접 한 일은 `uv run pytest`로 전체 테스트가 통과하는지 확인한 것이다. 수정 전·후 비교(`results/w13/E2-before-fix/`, `E3-before-fix/`), DB 재생성, ROPgadget 대조는 AI가 실행한 결과를 `results/`와 `data/gadgets/`의 파일로 확인할 수 있게 남겼다. AI가 틀린 사례: 12주차에 `add esp, 8`처럼 rsp 하위 레지스터에 쓰는 명령의 변화량을 0으로 계산했고, 13주차에는 ROPgadget의 `--depth 6`을 명령 6개로 오해해 "양쪽 집합이 같다"는 기대를 적었다가 대조가 어긋났다(`--depth`는 바이트 수라 90으로 고치고, 기대는 그대로 두고 포함 관계 check를 더했다). 막힌 지점은 PR #8 리뷰 4건의 원문을 가져오지 못한 것이었고, 코드에서 재현되는 4종(popcnt, 16비트 push·pop, enter, iret)으로 사례를 구성한 뒤 나머지 한 건(retf)은 5.2에 한계로 기록했다.

**안세진 (Claude Opus 4.8):** (여기에 작성)

**김수영:** (여기에 작성)

## 4. 테스트와 실험 결과

### 4.1 고정·추가 사례의 보호 적용 전·후 비교 `(표: 송유진 / 실제 트레이스·셸 시연: 안세진)`

- **쓸 것(송유진):** 고정 사례 3종의 전·후 비교표(트레이스 8개), 13주차 추가 사례 44건의 결과 요약(기대와 같음 35 · 다름 9)
- **쓸 것(안세진):** 실제 수집 트레이스에서 보호 전·후가 어떻게 다른지(execve 도달 대 그 전에 중단), 보호가 없을 때 실제로 셸이 뜨는 장면과 그 재현 환경
- **재료:** `results/w12/compare.md`, `results/w13/compare.md`, `README.md` '보호 적용 전·후 비교', `collect/attack_demo.md`, `traces/real/*.stdout.txt`

(여기에 작성)

### 4.2 구현 버그의 수정 전·후 `(김종훈)`

- **쓸 것:** 고친 버그 2건(E2 loop 계열 필터 누락, E3 rsp 변화 계산)을 같은 입력으로 수정 전·후 나란히, 고친 뒤 DB가 얼마나 달라졌는지
- **재료:** `results/w13/E2-before-fix/`, `results/w13/E3-before-fix/`, `results/w13/compare.md`, `docs/weekly/w13.md` 3절

13주차에 같은 입력으로 수정 전·후를 비교해 구현 버그 2건을 고쳤다(수정은 PR #17). 사례 파일은 기대 결과를 실행 전에 커밋했고(`cases/extra/E2-loop-filter.json`, `E3-rsp-delta.json`), 수정 전 결과는 코드를 고치기 전에 실행해 남겼다(`results/w13/E2-before-fix/`, `results/w13/E3-before-fix/`).

| | E2 loop 계열 필터 누락 | E3 rsp 변화 계산 오류 |
|---|---|---|
| 원인 | `image.classify`가 jcc·jrcxz만 조건 분기로 보고, capstone이 BRANCH_RELATIVE군만 주는 `loop`·`loope`·`loopne`은 평범한 명령으로 분류 | `_rsp_delta`가 명령 이름의 접두사로 판단: `popcnt`를 pop으로, 66 접두사 16비트 push·pop을 8바이트로, `enter`·`iretq`를 0으로 셈 |
| 같은 입력, 수정 전 | 단위 check 2개 실패. 합성 연쇄 `e2-loop-chain`: ROP(연쇄 12, 가운데 loop 조각까지 gadget으로 셈) | 단위 check 8개 중 7개 실패. `popcnt; ret` (sd, adv)=(8, 16), `push ax; ret` (−8, 0), `enter 8, 0; ret` (0, 8) |
| 같은 입력, 수정 후 | 단위 check 2개 통과. `e2-loop-chain`: 정상(연쇄 6) | 8개 모두 통과. 위 세 gadget이 각각 (0, 8), (−2, 6), (−16, −8). 중첩 enter·iretq·16비트 ret은 null |
| DB 변화 | loop 계열을 품은 조각 제거: rop_vault 164→157, libc 114,578→113,634(944개), ld-linux 10,687→10,572(115개). 추가된 gadget은 없다 | gadget 수는 그대로, sd·adv 값이 바뀐 gadget: libc 346개, ld-linux 17개, rop_vault 0개 |

(DB 변화는 수정 직전 커밋 `e0c0b3f`의 DB와 현재 `data/gadgets/`를 주소 단위로 비교해 센 값이다.)

**해석.** 두 수정 모두 의도한 명세(`docs/design.md` 1·4절)에 맞춘 것이라 "버그"로 분류했다. 다만 E2는 수정 뒤 같은 공격 입력이 ROP에서 정상으로 바뀌었다. 수정 전에는 loop 조각이 gadget으로 잘못 세어져 연쇄가 이어졌고, 수정 뒤에는 조건 분기를 품은 조각이 gadget이 아니라 연쇄가 거기서 끊긴다. 이는 버그가 아니라 gadget 정의의 한계이므로 5.2의 C1로 따로 다룬다. 14주차 본 측정에서도 같은 트레이스는 T=5~6에서만 탐지되고 T=11에서는 정상(연쇄 6)이다(`results/w14/README.md` 표 2).

### 4.3 반례 분석 `(심형섭)`

- **쓸 것:** 최종 반례 목록의 요약(분류별 건수와 대표 사례), 13주차 공통 피드백에 따른 재점검 결과 — '원논문 한계' 4건(C1·C4·C5·C7)의 원인이 구현이나 우리가 정한 값(T=11, W=8192, LRU, LBR 16)에 있지 않은지. 전체 표는 `docs/counterexamples.md`에 두고 여기에는 요약과 결론을 씁니다.
- **재료:** `docs/counterexamples.md`(먼저 채움), `results/w13/compare.md` 반례 목록, `results/w14/README.md` 표 2·표 4(반례 트레이스가 T·W에 따라 탐지되는지)

(여기에 작성)

### 4.4 실험

측정 방법(변수·고정값·입력 33개·지표·반복·예열·제외 기준)은 `experiments/README.md`에 측정 전에 정했고, 수치는 `results/w14/README.md`에 있습니다. 세 칸 모두 아래 두 질문에 답합니다(14주차 자료 7쪽).

1. 변수를 바꿨을 때 결과가 왜 달라졌는지, 또는 왜 그대로인지
2. 결과가 원논문의 설명과 같은지, 다르다면 구현의 어떤 차이 때문인지

예상과 다른 결과도 그대로 싣고 원인을 적습니다.

#### 실험 1: 임계값 T `(심형섭)`

- **쓸 것:** 표 1의 요약(오탐 수·탐지 수가 T에 따라 어떻게 바뀌는지)과 그래프, 실행 전 가설 3개가 맞았는지(`experiments/README.md` '실험 1'), 탐지 수가 줄어드는 T마다 어떤 트레이스가 빠지는지(표 2의 '탐지되는 T'), 논문 Ⅶ-A의 수치(정상 최대 10, 공격 최소 17, 권장 T 11~16)와 우리 값이 다른 까닭
- **재료:** `results/w14/README.md` 표 1·표 2, `results/w14/exp1-T/detect-by-T.svg`, `results/w14/exp1-T/by-trace.csv`
- **읽을 때 주의:** 표 1의 'execve 전에 탐지' 열은 **탐지한 위반만** 분모로 삼습니다(예: 9/9는 탐지한 9개가 모두 execve 전이라는 뜻). 놓친 위반은 '위반 탐지' 열과 표 2에서 봅니다.

(여기에 작성)

#### 실험 2: 윈도 크기 W `(김수영)`

- **쓸 것:** 표 3의 요약(W에 따른 체크포인트 수)과 그래프, 실행 전 가설(W를 키워도 체크포인트 수는 늘지 않는다)이 맞았는지, 판정과 탐지 스텝이 W에 따라 달라졌는지, 윈도 안 체인 E10(C7)이 W에 따라 탐지되는지, 논문 Ⅶ-C(8KB·16KB, 20KB 미만 권장)와 견주어 볼 점
- **재료:** `results/w14/README.md` 표 3·표 4, `results/w14/exp2-W/checkpoints-by-W.svg`, `results/w14/exp2-W/by-trace.csv`

(여기에 작성)

#### 실험 3: 판정 방식 ≥ 대 > `(송유진)`

- **쓸 것:** 표 5·표 6의 요약, 실행 전 가설(연쇄 11은 갈리고 10은 둘 다 정상)이 맞았는지, 11주차 기준(≥)과 논문 기준(>)의 차이가 어떤 입력에서만 드러나는지
- **재료:** `results/w14/README.md` 표 5·표 6, `docs/design.md` 2절

(여기에 작성)

### 4.5 다른 환경 재실행 `(기록: 안세진·김수영 / 정리: 송유진)`

- **쓸 것:** 어느 환경에서 다시 돌려 무엇이 같았는지(판정·연쇄·스텝·체크포인트 수), 새 폴더에 clone해 README대로 실행한 결과
- **재료:** `results/w14/repro.md`, `results/w12/repro.md`, CI 실행 기록(ubuntu·macos·windows)

(여기에 작성)

## 5. 원논문과의 차이 및 한계

### 5.1 원논문과의 구현 차이 `(김수영)`

- **쓸 것:** 아래 표의 빈칸(선택 이유, 동작상 영향)과, 수치가 원논문과 다른 곳의 원인. 표의 왼쪽 두 열은 README와 `docs/design.md`에 이미 적은 차이를 옮긴 것이니 틀린 곳이 있으면 고쳐 주세요. 해당 없는 칸은 비워 둡니다.
- **재료:** `README.md` '원논문과의 차이', `docs/design.md` 2절, `docs/weekly/w13.md` 4절의 '원논문과의 차이', 실험 결과(`results/w14/README.md`)

| 원논문 | 이 구현(대체한 것) | 선택 이유 | 동작상 영향 |
|---|---|---|---|
| 커널 모듈이 윈도 밖 페이지를 실행 불가로 두고 page fault로 검사 시점을 잡음 | 기록된 실행 트레이스의 pc를 차례로 넣어 윈도 밖 진입을 찾음(사용자 공간, 실행이 끝난 뒤 분석) | | |
| CPU의 LBR(최근 분기 16개)에서 과거 연쇄를 읽음 | 트레이스의 최근 간접 분기 16개로 흉내 | | |
| 미래 연쇄에서 jmp gadget은 레지스터 상태로 에뮬레이션해 따라감(Ⅴ-C) | ret gadget만 스택으로 따라가고 jmp·call gadget에서는 그 gadget까지 세고 멈춤 | | |
| 연쇄가 임계값을 넘으면("exceeds") 판정 | 연쇄 ≥ T(11주차 기준), `--cmp gt`로 논문 기준도 볼 수 있음 | | |
| 윈도 크기 8KB·16KB로 실험 | 크기는 논문 값을 따르고 교체 정책(LRU)은 우리 선택 | | |
| x86-32, 실제 CPU에서 실행 | x86-64(스택 8바이트 단위), 대상은 qemu-user에서 실행해 트레이스를 모음 | | |
| 탐지하면 프로세스를 끝냄 | 탐지한 체크포인트에서 분석을 멈추고 판정을 출력 | | |

**수치 차이:** (여기에 작성 — 예: 정상 실행의 최대 연쇄, 공격의 최소 연쇄가 논문 Ⅶ-A와 얼마나 다르고 왜 다른지)

### 5.2 한계 `(김종훈)`

- **쓸 것:** 세 갈래로 나눠 적습니다. ① 명세상 미지원: 다루지 않기로 한 입력과 실제로 돌렸을 때의 결과 ② 원논문 한계: 원논문도 막지 못하는 공격과 해당 절 ③ 개선 방향: 한계를 줄이는 데 필요한 정보나 구조(쓸 것이 있는 항목만)
- **재료:** `docs/counterexamples.md`, `docs/weekly/w13.md` 4절(수정하지 않은 반례 11항목), `results/w14/README.md` 표 2(트레이스별 탐지되는 T)

13주차 반례(`docs/counterexamples.md`)와 14주차 측정(`results/w14/README.md` 표 2: 트레이스가 탐지되는 T, 표 4: W를 바꿔도 같은지)을 근거로 세 갈래로 나눈다. 이 표에서 '탐지되는 T'는 5~17을 바꿔 가며 ROP로 판정되는 범위이고, 기본값은 T=11이다.

**① 명세상 미지원** — 우리가 다루지 않기로 정한 입력이고, 실제로 돌렸을 때의 결과는 다음과 같다.

| 번호 | 입력 | 실제 결과 | 근거 |
|---|---|---|---|
| C3 | 체크포인트 자리의 jmp gadget + 윈도 안 체인 (E5 `e5-jmp-window`) | 정상(연쇄 1). 탐지되는 T 없음, W 4,096~20,480 모두 같음 | 논문 Ⅴ-C(3)은 레지스터로 jmp gadget을 에뮬레이션하지만 우리 트레이스에는 레지스터가 없다 |
| C6 | 직접 jmp로 들어온 현재 gadget (E8 `e8-glue-cross-page`) | 정상(연쇄 10). 탐지되는 T 5~10 | 간접 분기로 들어오지 않은 현재 gadget은 과거·미래 어느 쪽에도 세지 않는다(`docs/design.md` 1절) |
| — | `retf`·`retfq`로 끝나는 gadget | DB에 libc 8,685개, ld-linux 845개, rop_vault 1개. 모두 adv=null이라 미래 연쇄가 거기서 멈춘다 | far return은 RIP와 함께 CS를 꺼내 코드 세그먼트를 바꿀 수 있어 에뮬레이션 없이는 rsp를 알 수 없다(`cases/extra/E3-rsp-delta.json` 메모) |
| C2 | ROPgadget과 주소 집합 대조 | rop_vault에서 우리 DB에만 있는 gadget 73개 | `[rip+…]` 간접 분기로 끝나는 조각은 ROPgadget이 내지 않는다. 우리 정의대로 동작한 것(`cases/extra/unit/test_e4_unaligned.py`) |

**② 원논문 한계** — 원논문의 방어도 막지 못하는 공격이고, 해당 절은 다음과 같다.

| 번호 | 입력 | 실제 결과 | 논문 절 |
|---|---|---|---|
| C1 | loop 조각을 가운데 끼운 체인 (E2 `e2-loop-chain`) | 정상(연쇄 6). 탐지되는 T 5~6, W와 무관 | Ⅸ-B: gadget은 직접·조건 분기가 없다는 가정. 분기하지 않도록 rcx·플래그를 맞추면 공격에 쓸 수 있다 |
| C4 | gadget 10개마다 명령 7개짜리 조각 (E7 `e7-long-every-10`) | 정상(연쇄 10). 탐지되는 T 5~10 | Ⅶ-B: 긴 gadget을 끼우면 윈도 전환마다 한 번만 센다 |
| C5 | 직접 jmp로 이은 gadget 접합 (E8 `e8-glue-same-page`) | 정상(연쇄 10). 탐지되는 T 5~10 | Ⅸ-B: gadget gluing |
| C7 | 윈도 안 gadget만 쓴 체인 (E10 `e10-in-window-only`) | 정상(연쇄 0). 탐지되는 T 없음, W 4,096~20,480 모두 같음 | Ⅸ-D: 윈도 안 코드만으로는 검사 시점이 없다 |
| — | pop rdi; ret + system의 짧은 체인 (E9 `e9-short-system`) | 정상(연쇄 3). 탐지되는 T 없음 | Ⅸ-C: 짧은 체인 |

- **재점검:** C1·C4·C5·C7은 13주차 조교 공통 피드백에 따라 "원인이 구현이나 우리가 정한 값에 있지 않은가"를 다시 본다(`docs/counterexamples.md` 2절). 표의 '탐지되는 T'가 5~10이나 5~6으로 낮은 것은, 우리 정상 입력 6개의 최대 연쇄가 1이어서 T를 낮춰도 오탐이 0/6이기 때문이다(표 1). 다만 T는 논문 권장 범위(11~16, Ⅶ-A)를 따랐고 정상 입력이 6개뿐이라, T를 낮추면 안전하다고 결론내지는 않는다.
- **C1의 분류:** C1은 loop 필터를 고친 직접적인 결과(4.2)다. 한계의 원인이 우리 gadget 정의(조건 분기를 품은 조각을 gadget으로 보지 않음)에 있는지, 논문의 가정에 있는지는 위 재점검에서 확정하며, 이 칸은 확정된 분류에 맞춘다.

**③ 개선 방향** — 쓸 것이 있는 항목만 적는다.

| 한계 | 개선 방향 | 적용 여부 |
|---|---|---|
| C3 | 스냅샷 스텝에 레지스터 기록을 더하고 jmp gadget을 에뮬레이션 | 트레이스 형식 변경이 필요해 하지 않음 |
| C4 | 논문의 연속 3개 윈도 누적 | 14주차 선택 실험 후보였으나 하지 않음 |
| C5 | 논문의 직접 분기 따라가기 | 하지 않음 |
| C6 | 현재 gadget을 연쇄에 1 더함 | 고정 사례 판정과 실제 정상 트레이스의 최대 연쇄(1)를 바꾸지 않지만 정의(`docs/design.md` 1절)를 바꾸는 일이라 적용하지 않음 |
| C1 | 조건 분기를 '뛰지 않음'으로 보고 지나가는 gadget 정의 확장 | gadget DB와 14주차 측정 결과가 모두 바뀌므로 하지 않고 한계로 남김 |

C2, C7, E9, retf는 정보나 구조의 부족이 아니라 정의상 또는 논문의 한계이므로 개선 방향을 적지 않는다.

## 참고 자료 `(송유진)`

- 원논문, 참고한 코드·라이브러리, AI 활용: `README.md` '참고 자료'에서 옮김
