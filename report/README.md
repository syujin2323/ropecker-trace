# 최종 보고서 (`report/`)

- [final_report.pdf](final_report.pdf) — 14주차 최종 보고서(A4 17쪽, 2026-12-04)
- 원고: [docs/final_report.md](../docs/final_report.md). 내용을 고칠 때는 원고를 고치고 PDF를 다시 만듭니다.
- 보고서가 인용하는 근거: `results/w12/`(고정 사례 전·후 비교), `results/w13/`(추가 사례·반례), `results/w14/`(실험), `docs/counterexamples.md`(최종 반례 목록), `docs/ai-log.md`(AI 활용 기록)

## PDF를 만든 방법

원고(Markdown)를 HTML로 바꾼 뒤 Chrome의 인쇄 기능으로 PDF를 만들었습니다(macOS 27, Google Chrome 158, markdown-it-py 4.3.0).

1. markdown-it-py(CommonMark + 표)로 `docs/final_report.md`를 HTML로 바꿉니다.
2. 그래프 두 개(`results/w14/exp1-T/detect-by-T.svg`, `results/w14/exp2-W/checkpoints-by-W.svg`)는 SVG 내용을 HTML에 그대로 넣습니다.
3. 인쇄용 CSS(A4, 본문 9.4pt, 쪽 번호)를 붙이고 Chrome을 `--headless --no-pdf-header-footer --print-to-pdf=report/final_report.pdf`로 실행합니다.

PDF는 원고를 그대로 변환한 것입니다(그림 아래의 파일 경로만 변환할 때 붙습니다). 원고와 PDF가 다르면 원고가 기준입니다.
