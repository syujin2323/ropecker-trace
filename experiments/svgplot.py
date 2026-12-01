"""실험 결과 그래프를 SVG 글자로 만든다. 외부 라이브러리를 쓰지 않고, 같은 값이면 같은 바이트가 나온다.

README와 PDF 보고서에 그대로 넣는 정적 그림이라 밝은 바탕 하나로 고정한다. 색은 계열 구분에만 쓰고
글자는 모두 먹색(TEXT·SUB·MUTED)으로 쓴다. 값 전체는 그림 옆의 표(results/w14/README.md)에 있다.
"""

from __future__ import annotations

from html import escape

SURFACE = "#fcfcfb"
TEXT = "#0b0b0b"
SUB = "#52514e"
MUTED = "#898781"
GRID = "#e1e0d9"
AXIS = "#c3c2b7"
BAND = "#f0efec"
SERIES = ("#2a78d6", "#eb6834")  # 계열 색(순서 고정): 1 파랑, 2 주황
FONT = "system-ui, -apple-system, 'Segoe UI', 'Apple SD Gothic Neo', 'Malgun Gothic', sans-serif"


def _n(v: float) -> str:
    """좌표를 소수 첫째 자리까지 적는다(환경이 달라도 같은 글자)."""
    return f"{v:.1f}"


def _text(x: float, y: float, s: str, size: int = 12, fill: str = SUB, anchor: str = "start", weight: str = "") -> str:
    w = f' font-weight="{weight}"' if weight else ""
    return f'<text x="{_n(x)}" y="{_n(y)}" font-size="{size}" fill="{fill}" text-anchor="{anchor}"{w}>{escape(s)}</text>'


def _width(s: str, size: int = 12) -> float:
    """글자 폭 어림(한글은 글자 크기만큼, 그 밖은 절반 남짓). 범례 간격을 잡는 데만 쓴다."""
    return sum(size if ord(c) >= 0x2E80 else size * 0.56 for c in s)


def nice_ticks(top: float, most: int = 6) -> list[int]:
    """0부터 top 이상까지의 눈금. 간격은 1·2·5·10·20·50… 중 눈금이 most개 이하가 되는 가장 작은 값."""
    top = max(1, int(top))
    step = 1
    for step in (1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000, 10000):
        if top / step <= most - 1:
            break
    last = -(-top // step) * step
    return list(range(0, last + 1, step))


def _frame(width: int, height: int, title: str, subtitle: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
        f'font-family="{FONT}" role="img" aria-label="{escape(title)}">',
        f"<title>{escape(title)}</title>",
        f'<rect width="{width}" height="{height}" fill="{SURFACE}"/>',
        _text(24, 30, title, 15, TEXT, weight="600"),
        _text(24, 50, subtitle, 12, SUB),
    ]


def _y_axis(parts: list[str], ticks: list[int], left: float, right: float, y_of, caption: str) -> None:
    for t in ticks:
        y = y_of(t)
        color = AXIS if t == 0 else GRID
        parts.append(f'<line x1="{_n(left)}" y1="{_n(y)}" x2="{_n(right)}" y2="{_n(y)}" stroke="{color}" stroke-width="1"/>')
        parts.append(_text(left - 8, y + 4, f"{t:,}", 11, MUTED, "end"))
    parts.append(_text(24, y_of(ticks[-1]) - 12, caption, 11, MUTED))  # 제목과 같은 왼쪽 줄에 맞춘다


def line_chart(
    title: str,
    subtitle: str,
    x_values: list,
    x_caption: str,
    series: list[dict],
    y_top: float,
    y_caption: str,
    band: tuple | None = None,
    width: int = 760,
    height: int = 400,
) -> str:
    """꺾은선 그래프. series = [{"name", "short", "values"(x_values와 같은 길이), "tips"(점마다 설명)}], 계열은 2개까지.

    band = (시작 x값, 끝 x값, 글자)면 그 구간에 옅은 띠를 깐다. 값은 양 끝 점에만 적고 나머지는 눈금과 표로 읽는다.
    """
    if not 1 <= len(series) <= len(SERIES):
        raise ValueError(f"계열은 1~{len(SERIES)}개만 그립니다")
    left, right, top, bottom = 64.0, width - 132.0, 104.0, height - 56.0
    ticks = nice_ticks(y_top)
    span = (len(x_values) - 1) or 1

    def x_of(i: int) -> float:
        return left + (right - left) * i / span

    def y_of(v: float) -> float:
        return bottom - (bottom - top) * v / ticks[-1]

    parts = _frame(width, height, title, subtitle)
    lx = 24.0
    for k, s in enumerate(series):  # 범례: 선 조각 + 점 + 이름
        parts.append(f'<line x1="{_n(lx)}" y1="72" x2="{_n(lx + 18)}" y2="72" stroke="{SERIES[k]}" stroke-width="2" stroke-linecap="round"/>')
        parts.append(f'<circle cx="{_n(lx + 9)}" cy="72" r="4" fill="{SERIES[k]}" stroke="{SURFACE}" stroke-width="2"/>')
        parts.append(_text(lx + 26, 76, s["name"], 12, SUB))
        lx += 26 + _width(s["name"]) + 28
    if band:
        i0, i1 = x_values.index(band[0]), x_values.index(band[1])
        half = (right - left) / span / 2
        bx0, bx1 = x_of(i0) - half, min(x_of(i1) + half, right + 8)
        parts.append(f'<rect x="{_n(bx0)}" y="{_n(top)}" width="{_n(bx1 - bx0)}" height="{_n(bottom - top)}" fill="{BAND}"/>')
        parts.append(_text((bx0 + bx1) / 2, top - 6, band[2], 11, MUTED, "middle"))
    _y_axis(parts, ticks, left, right + 8, y_of, y_caption)
    for i, xv in enumerate(x_values):
        parts.append(_text(x_of(i), bottom + 18, str(xv), 11, MUTED, "middle"))
    parts.append(_text((left + right) / 2, bottom + 40, x_caption, 12, SUB, "middle"))

    ends = []
    for k, s in enumerate(series):
        pts = [(x_of(i), y_of(v)) for i, v in enumerate(s["values"])]
        path = " ".join(f"{_n(x)},{_n(y)}" for x, y in pts)
        parts.append(f'<polyline points="{path}" fill="none" stroke="{SERIES[k]}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>')
        for (x, y), tip in zip(pts, s["tips"]):
            parts.append(f'<circle cx="{_n(x)}" cy="{_n(y)}" r="4" fill="{SERIES[k]}" stroke="{SURFACE}" stroke-width="2"><title>{escape(tip)}</title></circle>')
        ends.append([pts[-1][1], pts[-1][1], f"{s['short']} {s['values'][-1]}", pts[0], s["values"][0]])
    # 오른쪽 끝 이름표가 겹치면 위아래로 벌리고 가는 이음선을 긋는다
    order = sorted(range(len(ends)), key=lambda k: ends[k][0])
    for a, b in zip(order, order[1:]):
        gap = ends[b][1] - ends[a][1]
        if gap < 16:
            ends[a][1] -= (16 - gap) / 2
            ends[b][1] += (16 - gap) / 2
    for y_point, y_label, label, first, first_value in ends:
        if abs(y_label - y_point) > 1:
            parts.append(f'<line x1="{_n(right + 6)}" y1="{_n(y_point)}" x2="{_n(right + 14)}" y2="{_n(y_label)}" stroke="{AXIS}" stroke-width="1"/>')
        parts.append(_text(right + 18, y_label + 4, label, 12, TEXT))
        parts.append(_text(first[0], first[1] - 10, str(first_value), 12, TEXT, "middle"))
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def column_chart(
    title: str,
    subtitle: str,
    columns: list[dict],
    x_caption: str,
    y_caption: str,
    width: int = 560,
    height: int = 360,
) -> str:
    """세로 막대 그래프(계열 하나). columns = [{"label", "sub", "value", "tip"}]. 막대마다 값을 위에 적는다."""
    left, right, top, bottom = 64.0, width - 32.0, 84.0, height - 72.0
    ticks = nice_ticks(max(c["value"] for c in columns))
    slot = (right - left) / len(columns)
    bar = min(24.0, slot * 0.5)

    def y_of(v: float) -> float:
        return bottom - (bottom - top) * v / ticks[-1]

    parts = _frame(width, height, title, subtitle)
    _y_axis(parts, ticks, left, right, y_of, y_caption)
    for i, c in enumerate(columns):
        cx = left + slot * (i + 0.5)
        x0, x1, y1 = cx - bar / 2, cx + bar / 2, y_of(c["value"])
        r = min(4.0, max(0.0, bottom - y1))  # 위쪽만 둥글게, 바닥은 반듯하게
        d = (
            f"M{_n(x0)},{_n(bottom)} L{_n(x0)},{_n(y1 + r)} Q{_n(x0)},{_n(y1)} {_n(x0 + r)},{_n(y1)} "
            f"L{_n(x1 - r)},{_n(y1)} Q{_n(x1)},{_n(y1)} {_n(x1)},{_n(y1 + r)} L{_n(x1)},{_n(bottom)} Z"
        )
        parts.append(f'<path d="{d}" fill="{SERIES[0]}"><title>{escape(c["tip"])}</title></path>')
        parts.append(_text(cx, y1 - 8, f"{c['value']:,}", 12, TEXT, "middle"))
        parts.append(_text(cx, bottom + 18, c["label"], 12, SUB, "middle"))
        parts.append(_text(cx, bottom + 34, c["sub"], 11, MUTED, "middle"))
    parts.append(f'<line x1="{_n(left)}" y1="{_n(bottom)}" x2="{_n(right)}" y2="{_n(bottom)}" stroke="{AXIS}" stroke-width="1"/>')
    parts.append(_text((left + right) / 2, bottom + 56, x_caption, 12, SUB, "middle"))
    parts.append("</svg>")
    return "\n".join(parts) + "\n"
