# ropecker-trace

**ROPecker(NDSS 2014)의 gadget 연쇄 탐지를 실행 트레이스 기반 사용자 공간 명령행 도구로 재현**하는 소프트웨어및시스템보안(2026-2) 논문 구현 프로젝트입니다. 실행 트레이스를 입력받아 체크포인트마다 과거 + 미래 gadget 연쇄를 세고, 임계값 이상이면 ROP로 판정해 연쇄 길이와 gadget 주소를 출력합니다.

- 논문: Cheng et al., *ROPecker: A Generic and Practical Approach for Defending Against ROP Attacks*, NDSS 2014 ([PDF](https://www.ndss-symposium.org/wp-content/uploads/2017/09/02_1_1.pdf))
- 팀: 6조 — 송유진(팀장, 기반·CLI·비교 실행기·실험 스크립트), 심형섭(과거 연쇄·통합 판정), 김종훈(gadget DB), 안세진(트레이스 수집), 김수영(윈도·미래 연쇄)
- 저장소: https://github.com/syujin2323/ropecker-trace (이 문서의 상대 경로와 링크는 저장소 루트 기준입니다)
- 최종 보고서: [report/final_report.pdf](report/final_report.pdf) (원고 [docs/final_report.md](docs/final_report.md))
- 원 논문은 커널 모듈과 CPU의 LBR을 쓰지만, 이 저장소는 **실행 트레이스(명령어 주소 시퀀스)**를 입력받아 같은 판정 로직(과거 연쇄 + 미래 연쇄 ≥ T)을 재현합니다. 정의·형식·원논문과의 차이는 [docs/design.md](docs/design.md)에 있습니다.

## 실행 환경

| 항목 | 버전·내용 |
|---|---|
| 분석·테스트 OS | macOS 27 (Apple Silicon, arm64), Windows 11·10 (PowerShell), Ubuntu (GitHub Actions) — CI가 세 OS에서 모두 실행, 재실행 기록은 `results/w12/repro.md`·`results/w14/repro.md` |
| Python | 3.11 (`.python-version`, uv가 자동 설치. 개발 기준 3.11.15, 재실행·CI에서 3.11.0·3.11.9·3.11.18도 확인) |
| 패키지 관리 | [uv](https://docs.astral.sh/uv/) (0.11.28·0.12.22·0.13.9에서 확인), 버전 고정은 `uv.lock` |
| 의존성 | capstone 5.0.9, pyelftools 0.33 (개발: pytest 9.2.0, ruff 0.17.5, ROPgadget 7.7) |
| 대상 프로그램 | `target/bin/rop_vault` — 6주차 실습 소스, `ubuntu:22.04`(amd64) gcc 11.4.0, `-O0 -fno-stack-protector -no-pie -z noexecstack` |
| 대상 라이브러리 | `target/sysroot` — glibc 2.35-0ubuntu3.18 (빌드 이미지에서 추출, 해시는 `target/SHA256SUMS`) |
| 대상 빌드·트레이스 수집 | Docker (macOS는 OrbStack/Docker Desktop, Windows는 Docker Desktop WSL2). 분석·테스트에는 필요 없음 |
| 트레이스 수집 이미지 | `collect/Dockerfile` — debian bookworm-slim(digest 고정), qemu-user 7.2, gdb-multiarch 13.1 |

모든 경로는 저장소 루트 기준 상대 경로입니다.

## 빠른 시작

| | macOS | Windows (PowerShell) |
|---|---|---|
| uv 설치 | `brew install uv` | `winget install --id=astral-sh.uv -e` |

```bash
git clone https://github.com/syujin2323/ropecker-trace.git
cd ropecker-trace
uv sync          # Python 3.11 + capstone, pyelftools, pytest (uv.lock 그대로) + 이 저장소(src/ropecker)를 편집 가능으로 설치
uv run pytest    # 184 passed (14주차 실험 결과가 이 환경에서도 같은지 보는 재현 검사 포함)
```

- Windows PowerShell에서 한글이 깨지면 먼저 `$env:PYTHONUTF8 = "1"`을 실행합니다(CI도 같은 설정).
- 구현 코드는 `src/ropecker/`에 있고 `uv sync`가 이 저장소를 가상 환경에 연결해 줍니다. 그래서 `git pull`로 구조가 바뀐 판을 받은 뒤에는 `uv sync`를 한 번 다시 실행합니다(`uv run …`은 알아서 맞춥니다).

## 한 줄 실행

```bash
# 보호 적용 후: 체크포인트마다 gadget 연쇄를 세어 판정 (종료 코드 0 정상, 1 ROP, 2 오류·미구현)
uv run python -m ropecker --trace traces/synth/f2-violation.jsonl.gz --window 8192 --threshold 11

# 보호 적용 전: 탐지 없이 실행 요약만 (위반 트레이스는 execve(59)에 도달 = 셸 실행)
uv run python -m ropecker --trace traces/synth/f2-violation.jsonl.gz --window 8192 --threshold 11 --no-check
```

- `.venv`를 활성화했다면 `uv run` 없이 `python -m ropecker --trace traces/synth/f2-violation.jsonl.gz --window 8192 --threshold 11`처럼 실행해도 됩니다(11주차 보고서 명령의 `t.log` 자리에 트레이스 경로를 넣습니다).
- 결과 JSON 저장은 `--json result.json`, 체크포인트별 방어자 판정 로그 출력은 `--verbose`, 논문 기준(연쇄 > T) 비교는 `--cmp gt`
- 합성 트레이스 4개(`traces/synth/`)는 11주차 동결 사례의 기준 입력입니다. `uv run python -m ropecker.synth`로 언제든 같은 파일이 다시 만들어집니다. 실제 수집 트레이스(`traces/real/`, 정상·위반)도 `--trace traces/real/f2-violation.jsonl.gz`처럼 경로만 바꿔 같은 명령으로 판정합니다.

보호 적용 후 명령의 화면 출력은 아래와 같고 종료 코드는 1입니다. `--no-check`를 붙이면 `판정: 미검사 (--no-check, 보호 적용 전)`과 마지막 줄만 나오고 종료 코드는 0입니다.

```text
판정: ROP (연쇄 길이 17 = 과거 1 + 미래 16, 기준 연쇄 ≥ 11)
체크포인트: 스텝 3, pc 0x7ffff7da9659, 이유 window
  gadget 0x7ffff7da9659 (libc.so.6+0x29659, past)
  gadget 0x7ffff7daa179 (libc.so.6+0x2a179, future)
  … (future gadget 15줄 더)
실행 스텝 24, 트레이스 종료 syscall:59
```

## 검증 사례

11주차 보고서(11/16 재제출본) 4.5의 정상·위반·경계 사례입니다. 문구와 기대 결과는 `cases/fixed/frozen.json`에 그대로 두고, `tests/test_frozen.py`가 해시로 잠가 바꾸지 않습니다. 모호했던 판정 기준을 코드·출력값으로 정한 내용은 `docs/design.md` 2절에 있습니다.

| 구분 | 입력 | 기대 결과 | 트레이스 (check id) |
|---|---|---|---|
| 정상 | 6주차 실습 바이너리를 버퍼 크기 미만의 평범한 문자열로 실행한 트레이스 | 미탐지. 판정 "정상", 연쇄 길이 10 이하(T=11 미만), 프로그램 정상 종료 | `f1-normal` (합성·실제 수집) |
| 위반 | 같은 바이너리에서 gadget 17개가 연달아 이어지는 ROP 실행 트레이스 | 탐지. 연쇄 길이가 임계값 11 이상이므로 판정 "ROP", 연쇄를 이룬 gadget 주소 출력 | `f2-violation` (합성·실제 수집) |
| 경계 | 연쇄 길이가 임계값과 정확히 같은 11인 체인, 그리고 10인 체인 | 기준이 "T 이상"이므로 11은 "ROP", 10은 "정상". 한 칸 차이로 판정이 갈리는지 확인 | `f3-boundary-11`, `f3-boundary-10` (합성, 실제 수집은 13주차 E1) |

트레이스 파일은 `traces/synth/<check id>.jsonl.gz`(합성, 정답 포함)와 `traces/real/<check id>.jsonl.gz`(실제 수집)입니다.

## 보호 적용 전·후 비교

```bash
uv run python scripts/run_cases.py
```

- 동결 사례의 트레이스 8개(합성 4개 + 실제 수집 4개)를 보호 적용 전(`--no-check`)과 후(기본 실행 + `--verbose`)로 같은 조건(W=8192, T=11)에서 한 번씩 실행합니다. 경계 사례의 실제 수집 트레이스 2개는 13주차에 E1으로 수집해 추가됐습니다.
- 결과는 `results/w12/compare.md`(비교표)와 `results/w12/runs/`(콘솔 로그·결과 JSON)에 남습니다. 표의 '일치'는 `uv run pytest`의 동결 사례 테스트와 같은 기준입니다.
- 현재 결과는 아래 표와 같습니다(적용 후 판정 일치 8 · 불일치 0 · 미구현 0 · 오류 0). 담당 모듈이 아직 stub(`NotImplementedError`)이면 '적용 후' 열에 "미구현"이 나옵니다.

| 구분 | 트레이스 | 보호 적용 전 (`--no-check`) | 보호 적용 후 (탐지) | 기대와 일치 |
|---|---|---|---|---|
| 정상 | 합성 `f1-normal` | 8스텝, 끝 exit:0 | 정상, 연쇄 0 | 일치 |
| 정상 | 실제 `f1-normal` | 9,368스텝, 끝 exit:0 | 정상, 최대 연쇄 1 | 일치 |
| 위반 | 합성 `f2-violation` | 24스텝, 끝 syscall:59 (execve 호출) | ROP, 연쇄 17, 스텝 3에서 중단 | 일치 |
| 위반 | 실제 `f2-violation` | 8,443스텝, 끝 syscall:59 (execve 호출 지점까지 제어 흐름 탈취) | ROP, 연쇄 18, 스텝 8422에서 중단 (execve는 스텝 8442) | 일치 |
| 경계 | 합성 `f3-boundary-11` | 18스텝, 끝 max_steps | ROP, 연쇄 11, 스텝 3에서 중단 | 일치 |
| 경계 | 실제 `f3-boundary-11` (E1 수집) | 8,436스텝, 끝 syscall:59 (execve 도달) | ROP, 연쇄 11, 스텝 8422에서 중단 | 일치 |
| 경계 | 합성 `f3-boundary-10` | 17스텝, 끝 max_steps | 정상, 연쇄 10 | 일치 |
| 경계 | 실제 `f3-boundary-10` (E1 수집) | 8,435스텝, 끝 syscall:59 (execve 도달) | 정상, 연쇄 10 | 일치 |

- 스텝 번호는 0부터 셉니다. '중단'은 탐지기가 ROP로 판정하고 분석을 멈춘 스텝입니다(원논문은 이때 프로세스를 끝냅니다).
- `max_steps`는 합성 경계 트레이스가 체인 뒤 gadget이 아닌 지점에서 기록을 마쳤다는 뜻입니다(종료·syscall 없음).
- 실제 위반 트레이스는 수집기가 execve 스텝을 기록한 직후 대상을 끝낸 기록이라 셸이 실제로 뜨지는 않았습니다(`traces/real/f2-violation.stdout.txt`의 `Terminated via GDBstub`).
- 실제 위반의 연쇄 18은 페이로드 gadget 17개에, `read`가 복귀한 `vuln` 끝 `nop; leave; ret`(0x4012a5)이 gadget 시작 주소라 과거 연쇄에 하나 더 들어간 값입니다.
- **보호가 없을 때 실제로 `/bin/sh`가 뜨는 장면**은 `collect/attack_demo.md`에 있습니다(수집 트레이스와 달리 추적 없이 실행, leak 기반 ret2libc로 macOS·Windows/WSL2 두 환경에서 재현). 보호(ROPecker)를 켜면 같은 공격이 execve 전에 gadget 연쇄로 탐지돼 멈춥니다.

## 추가 검증 사례 (13주차)

고정 사례 3종은 그대로 두고, 정상·위반·경계 입력을 `cases/extra/`에 사례 하나 = 파일 하나로 더해 반례를 찾습니다. 기대 결과는 실행 전에 적고, 기대와 다른 결과는 반례 목록(C1…)으로 모아 구현 버그·명세상 미지원·원논문 한계로 분류합니다. 형식과 작성 순서는 [cases/extra/README.md](cases/extra/README.md), 계획과 담당은 이슈 #13에 있습니다.

```bash
uv run python -m ropecker.synth --extra --only E7                   # 합성 스펙 → traces/extra/ (이미 있는 트레이스는 건너뜀)
uv run python scripts/run_cases.py --cases cases/extra --only E7    # 자기 사례만 → results/w13-only.tmp/ (커밋 안 함)
uv run python scripts/run_cases.py --cases cases/extra              # 전체 → results/w13/compare.md(사례 표 + 반례 목록), results/w13/runs/
```

## 실험 (14주차)

변수 하나만 바꿔 가며 같은 입력 33개(정상 6 · 위반 19 · 참고 8)를 판정합니다. 변수·고정값·입력 목록·지표·반복·예열·제외 기준은 [experiments/README.md](experiments/README.md)에 측정 전에 정해 두었습니다.

| 실험 | 바꾸는 값 | 고정 |
|---|---|---|
| 1 (주) | 임계값 T = 5~17 | W=8192, 판정 연쇄 ≥ T, LBR 깊이 16, 정렬 검사 끔 |
| 2 (보조) | 윈도 크기 W = 4096·8192·16384·20480 | T=11, 판정 연쇄 ≥ T |
| 3 (선택) | 판정 방식 ≥ 대 > | T=11, W=8192 |

```bash
uv run python experiments/sweep.py --check    # 다시 돌려서 판정·연쇄·스텝이 results/w14/와 같은지 비교(파일은 바꾸지 않음)
uv run python experiments/sweep.py --var T --values 5-17 --repeat 3   # 실험 하나만 → results/w14-only.tmp/ (커밋 안 함)
uv run python experiments/sweep.py            # 본 측정: 실험 1·2·3 → results/w14/ (고친 파일이 없는 커밋 상태에서만 실행됨)
```

- 결과 요약(표와 그래프)은 [results/w14/README.md](results/w14/README.md), 원본은 `results/w14/exp*/raw.csv`입니다.
- 본 측정(2026-12-02, 커밋 `e74bce6`): 모든 조건에서 정상 오탐은 0건입니다. 위반 19개 가운데 T=5에서 16개, T=11에서 11개, T=17에서 4개를 탐지합니다(표 1). 실제 정상 트레이스의 체크포인트 수는 W=4,096에서 346개, W=20,480에서 161개입니다(표 3). 판정을 연쇄 > T로 바꾸면 탐지가 11개에서 9개로 줄어듭니다(표 5).
- 판정·연쇄·스텝·체크포인트 수는 같은 입력이면 어느 환경에서나 같습니다. `--check`와 CI의 `tests/test_sweep.py`가 커밋된 결과와 비교하고, 재실행 기록은 `results/w14/repro.md`에 남깁니다.

## 결과 위치와 출력의 의미

| 무엇 | 어디 | 읽는 법 |
|---|---|---|
| 한 줄 실행의 화면 출력 | 터미널, `--json 경로`로 파일 저장 | `판정: ROP`면 연쇄 길이가 기준에 닿아 그 체크포인트에서 멈춘 것, `판정: 정상`이면 가장 긴 연쇄를 보여 줍니다. 종료 코드 0 정상 · 1 ROP · 2 오류. 형식은 `docs/design.md` 5절 |
| 고정 사례 3종의 보호 적용 전·후 | `results/w12/compare.md`, `results/w12/runs/` | 표 한 행 = 트레이스 하나. `*.before.log`는 탐지 없이 실행한 요약, `*.after.log`는 체크포인트별 판정 로그 |
| 13주차 추가 사례 44건과 반례 목록 | `results/w13/compare.md`, `results/w13/runs/` | '기대와 다름'이 반례(C1~C9)이고 분류·근거가 함께 있습니다. 수정 전 결과는 `results/w13/E*-before-fix/` |
| 14주차 실험 | `results/w14/README.md`, `results/w14/exp*/` | 표 1~6과 그래프. `by-trace.csv`는 조건 × 트레이스, `raw.csv`는 반복마다 한 줄, `env.json`은 측정 조건 |
| 최종 반례 목록 | `docs/counterexamples.md` | 13주차 분류에 14주차 실험 결과와 재점검을 더한 목록 |
| 최종 보고서 | `report/final_report.pdf` | 원고는 `docs/final_report.md`, PDF를 만든 방법은 `report/README.md` |
| AI 활용 기록 | `docs/ai-log.md` | 사람·날짜별 요청, AI가 쓴 부분, 직접 확인한 부분 |

## 원논문과의 차이

- 커널 모듈·page fault·CPU의 LBR 대신 기록된 실행 트레이스를 사용자 공간에서 분석합니다. LBR은 트레이스의 최근 간접 분기 16개로 흉내 냅니다(§II-B).
- 판정은 11주차 보고서대로 연쇄 ≥ T(기본 T=11)입니다. 논문은 T 초과("exceeds")이며 `--cmp gt`로 논문 기준 판정도 볼 수 있습니다.
- 미래 연쇄는 ret gadget만 따라갑니다. jmp·call gadget과 rsp 변화를 알 수 없는 gadget(`leave` 등)에서는 그 gadget까지 세고 멈춥니다. 논문의 jmp 에뮬레이션(§V-C)은 트레이스에 레지스터 값이 없어 하지 않습니다(13주차 E5에서 결정).
- 윈도는 최근 실행한 코드 페이지 W/4096개(LRU, 기본 W=8192)입니다. 크기는 논문 실험값(8KB·16KB)을 따르고 교체 정책은 우리 선택입니다.
- 대상은 x86-64(논문은 x86-32)라 스택 변위가 8바이트 단위이고, 대상 실행은 qemu-user에서 합니다. 정의는 `docs/design.md`에 있습니다.

## 진행 현황

| 모듈 | 레인(라벨) | 상태 | 목표 |
|---|---|---|---|
| `model.py` 계약, `trace.py` 입출력, `cli.py` | infra | ✅ M0 | — |
| `image.py` 모듈 적재·명령 분류 | infra | ✅ M0 | — |
| `synth.py` 합성 트레이스 4개(동결 사례 기준) | infra | ✅ M0 | — |
| `target/` 빌드·sysroot | infra | ✅ M0 | — |
| `collect/` 수집 이미지·`gdb_trace.py` | collect | ✅ 정상·위반 입력 실제 트레이스(재수집 시 같은 파일) · ✅ 13주차 경계(E1)·짧은 페이로드(E9)·정상 입력 세트(E12) 실제 트레이스 | W12 (11/23) · W13 (11/28) |
| `gadgetdb.py` gadget DB (`python -m ropecker.gadgetdb` → `data/gadgets/` 3개) | db | ✅ scan·build·save·GadgetDB · ✅ ROPgadget 교차검증 `compare_ropgadget`(E4) · loop 계열 필터·rsp 변화 계산 수정(E2·E3) | W12 (W13) |
| `lbr.py`·`past.py` 과거 연쇄 (최근 16개, ret 우선) | past | ✅ | W12 |
| `window.py`·`future.py` 윈도·미래 연쇄 (ret만) | future | ✅ LRU 윈도·위험 syscall 체크포인트·ret 미래 연쇄 · jmp gadget은 그 gadget까지 세고 멈춤(13주차 E5에서 결정, 에뮬레이션은 레지스터 기록이 필요해 하지 않음) | W12 (W13) |
| `detector.py` 통합 판정 | past·infra | ✅ (모든 레인 연결, 결과 `stubs` 빈 목록) | W12 |
| `scripts/run_cases.py` 보호 적용 전·후 비교표, CLI 판정 로그(`--verbose`) | infra | ✅ 적용 전·후 비교표(적용 후 판정 일치 8 · 미구현 0)·판정 로그 | W12 |
| `cases/extra`·`extra.py` 추가 사례 형식·검사, `synth.py --extra` 합성 스펙, `run_cases.py --cases` 실행·반례 목록 | infra | ✅ | W13 (11/24) |
| 추가 사례 E1~E12 실행·반례 분류 | all | ✅ E1~E12 실행·분류(기대와 다름 9: 원논문 한계 4 · 명세상 미지원 3 · 반례 아님 2, 고친 구현 버그 2) · ✅ 반례 분류표 C1~C9(`results/w13/compare.md`, w13.md 2절) | W13 (11/30) |
| `experiments/` 14주차 실험(주 T=5~17, 보조 W, 선택 판정 방식) | infra | ✅ 계획 확정(11/29)·측정 기준 보강(12/2, `experiments/README.md`) · ✅ `sweep.py`(본 측정·`--check` 재실행 비교) · ✅ 본 측정(2026-12-02) 결과 `results/w14/` | W14 |
| 저장소 구조를 14주차 자료에 맞춤(`src/`, `cases/fixed/`, `report/`) | infra | ✅ 12/2 (실행 명령과 결과는 그대로) | W14 |
| 최종 보고서 `docs/final_report.md` → `report/final_report.pdf`, 최종 반례 목록 `docs/counterexamples.md` | all | ✅ 담당 칸 작성과 최종 반례 목록(12/3) · 취합과 PDF(12/4) | W14 |

레인별 계약 예시 테스트(`tests/test_<모듈>.py`)는 미구현이면 xfail로 표시되고, 구현이 들어오면 저절로 pass/fail로 바뀝니다. 모든 레인이 구현되어 xfail은 없습니다(12/4 기준 `uv run pytest`: 184 passed — 14주차 실험 결과의 재현 검사 포함). 추가 사례 형식 검사는 `tests/test_extra.py`가 합니다.

## 저장소 구조

14주차 자료의 구조(`README.md`, `report/`, `src/`, `cases/fixed/`, `cases/extra/`, `experiments/`, `results/`, `docs/`)를 따르고, 이 프로젝트에 필요한 폴더(`traces/`, `data/`, `target/`, `collect/`, `tests/`, `scripts/`)를 더했습니다.

```
README.md        요약, 환경, 실행 방법, 결과 위치
report/          final_report.pdf — 최종 보고서(원고는 docs/final_report.md)
src/ropecker/    구현 코드(순수 Python) — model.py가 레인 사이의 계약, cases.py가 고정 사례 판정 기준
cases/fixed/     frozen.json — 11주차 고정 사례 3종(해시로 잠금)
cases/extra/     13주차 추가 사례·반례(사례 하나 = 파일 하나, 형식은 extra/README.md)
experiments/     14주차 실험 스크립트 sweep.py와 계획·측정 기준(README.md)
results/         w12/(고정 사례 전·후 비교표·로그), w13/(추가 사례 표·반례 목록·로그), w14/(실험 결과표·원본·그래프)
docs/            design.md(정의·형식), counterexamples.md(최종 반례 목록), ai-log.md(AI 활용 기록), final_report.md(최종 보고서 원고), weekly/(주간보고서 원고)
traces/          입력 트레이스: synth/(합성, 정답 포함) real/(실제 수집) extra/(13주차 추가 사례 합성)
data/gadgets/    모듈별 gadget DB
target/          대상 바이너리 소스·빌드 스크립트·바이너리·sysroot
collect/         x86 실행·트레이스 수집(Docker)
tests/           pytest — test_frozen.py가 11주차 고정 사례 실행, test_sweep.py가 실험 스크립트와 결과 재현 검사
scripts/         run_cases.py(보호 적용 전·후 비교표, --cases로 13주차 추가 사례)
```

## 함께 작업하는 방법

**main은 PR로만 바꿉니다.** 리뷰 승인은 필요 없고, **CI(ubuntu·macos·windows)가 통과하면 본인이 병합**합니다. 레인마다 파일이 나뉘어 있어 PR끼리 충돌할 일이 적습니다.

```bash
git switch main && git pull && uv sync
git switch -c feat/<레인>-<주제>      # 예: feat/past-chain
# 작업
uv run pytest && uv run ruff check .
git push -u origin HEAD
gh pr create --fill                   # 또는 GitHub 웹에서 PR 생성
gh pr merge --auto --rebase           # CI 3 OS가 통과하면 자동 병합(나눈 커밋을 그대로 main에 반영)
```

- **CI가 빨간색이면:** PR의 "Details"에서 어느 OS의 어떤 테스트가 깨졌는지 보고, 고쳐서 같은 브랜치에 다시 push합니다.
- **계약 지키기:** 트레이스·DB·결과 형식을 바꾸면 `docs/design.md`와 `src/ropecker/model.py`를 같은 PR에서 고칩니다.
- **PR 템플릿:** 단위 입출력 확인(입력 → 출력)과 AI 활용 4칸을 채우면 그대로 주간보고서 재료가 됩니다.
- **주간보고서:** 각자 `docs/weekly/wNN.md`를 일요일까지 PR로 올리고, 팀장이 월요일에 PDF로 묶어 제출합니다. 14주차는 주간보고서 대신 최종 보고서(`docs/final_report.md`)의 자기 칸을 채웁니다.

## 트레이스 수집

x86-64 대상 실행은 `collect/`의 Docker 이미지 안에서만 합니다(qemu-user gdbstub + gdb Python API). 수집한 트레이스는 커밋하므로, Docker가 없어도 분석과 테스트는 모두 할 수 있습니다. 자세한 내용은 [collect/README.md](collect/README.md)에 있습니다. 같은 입력이면 누가 수집해도 같은 파일이 나오므로, 다시 수집한 뒤 `git status`에 `traces/real/` 변경이 없으면 재현된 것입니다(정상 입력은 맥 OrbStack·Windows Docker Desktop, 위반 입력은 Windows에서 확인. 기록: `collect/README.md` '재현성', `results/w12/repro.md`).

```bash
docker build -t rc-collect collect/
# macOS
docker run --rm -v "$PWD":/w -w /w rc-collect bash collect/run.sh f1-normal
```
```powershell
# Windows (PowerShell, Docker Desktop WSL2 백엔드)
docker run --rm -v "${PWD}:/w" -w /w rc-collect bash collect/run.sh f1-normal
```

## 출처

- 대상 프로그램 `target/src/rop_vault.c`, `Makefile`: 과목 실습 저장소 [RAKKUNN/SSS-2026-CTF](https://github.com/RAKKUNN/SSS-2026-CTF)의 6주차 ROP 실습(`전반부_2-7주차/week06_rop/05_rop/src`) 원본입니다. 다시 빌드한 바이너리의 주소(`pop rdi; ret` 0x4011de, `main` 0x4012a8 등)는 과목 원본 바이너리와 같습니다.

## 참고 자료

- 원논문: Cheng et al., *ROPecker: A Generic and Practical Approach for Defending Against ROP Attacks*, NDSS 2014 (맨 위 '논문' 항목의 PDF)
- 참고한 코드·라이브러리: capstone 5.0.9(디스어셈블), pyelftools 0.33(ELF 읽기), ROPgadget 7.7(gadget 교차 검증), qemu-user·gdb-multiarch(트레이스 수집), pytest·ruff(검증), uv(환경 고정). 대상 프로그램은 위 '출처'의 6주차 실습 코드입니다.
- AI 활용: Claude (Anthropic) Opus 5.5·Opus 4.8·Sonnet 5.5·Fable 5.2와 ChatGPT (OpenAI) GPT-6.2의 도움을 받아 설계·구현·문서 작업을 했습니다. 사람·날짜별 사용 모델, 요청 내용, AI가 쓴 부분과 직접 확인한 부분, 채택·수정한 부분, 어려웠던 점은 [docs/ai-log.md](docs/ai-log.md)에, 사람별 요약은 최종 보고서 3절에 있습니다.
