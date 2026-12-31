"""결과 출력: 터미널, JSON, HTML."""

from __future__ import annotations

import datetime as dt
import json
import re
from collections import Counter
from dataclasses import asdict
from html import escape

from . import __version__
from .model import SEVERITIES, SEVERITY_KO, Report

CATEGORY_KO = {"dependency": "의존성", "code": "코드", "secret": "비밀키", "web": "웹"}
_ANSI = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "unknown": "\033[90m"}
MAX_REFS = 5


def _clean(text: str) -> str:
    """점검 대상에 든 제어 문자가 터미널을 조작하지 못하게 한다."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", text)


def _summary(*reports: Report) -> str:
    counts = Counter(f.severity for r in reports for f in r.findings)
    return "  ".join(f"{SEVERITY_KO[s]} {counts[s]}" for s in SEVERITIES if counts[s] or s != "unknown")


def _verdict(report: Report) -> str:
    if report.errors:
        return "검사가 완전하지 않습니다. 아래 '검사 실패'를 먼저 확인하세요."
    if report.findings:
        return f"{len(report.findings)}개 항목을 확인하세요."
    return "검사한 범위에서는 발견된 문제가 없습니다."


def to_text(reports: list[Report], color: bool = False) -> str:
    """대상이 여럿이면 각 결과 뒤에 한눈에 보는 요약을 붙인다."""
    text = f"\n\n{'=' * 60}\n\n".join(_target_text(r, color) for r in reports)
    if len(reports) > 1:
        rows = [f"  {_summary(r)}  {_clean(r.target)}{'  (검사 불완전)' if r.errors else ''}" for r in reports]
        text += "\n\n" + "=" * 60 + f"\n\n전체 요약 ({len(reports)}곳)\n" + "\n".join(rows)
    return text


def _target_text(report: Report, color: bool) -> str:
    lines = [f"점검 대상: {_clean(report.target)}", _summary(report), _verdict(report), ""]
    for f in report.findings:
        label = f"[{SEVERITY_KO[f.severity]}]"
        if color:
            label = f"{_ANSI[f.severity]}{label}\033[0m"
        status = "확인됨" if f.confirmed else "의심, 직접 확인 필요"
        lines.append(f"{label} {_clean(f.title)}  ({CATEGORY_KO[f.category]}, {status})")
        lines.append(f"    위치: {_clean(f.location)}")
        if f.detail:
            lines.append(f"    내용: {_clean(f.detail)}")
        for ref in f.refs[:MAX_REFS]:
            lines.append(f"    - {ref['id']} [{SEVERITY_KO[ref['severity']]}] {_clean(ref['summary'])[:100]}")
        if len(f.refs) > MAX_REFS:
            lines.append(f"    - 그 외 {len(f.refs) - MAX_REFS}건 (--html 또는 --json에서 전체 확인)")
        lines.append(f"    해결: {_clean(f.fix)}")
        lines.append("")
    for title, items in (("검사 실패", report.errors), ("검사한 것", report.checked), ("알아둘 점", report.notices)):
        if items:
            lines.append(f"{title}:")
            lines += [f"  - {_clean(i)}" for i in items]
    return "\n".join(lines)


def to_json(reports: list[Report]) -> str:
    data = {
        "tool": "seccheck",
        "version": __version__,
        "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "complete": not any(r.errors for r in reports),
        "reports": [asdict(r) for r in reports],
    }
    return json.dumps(data, ensure_ascii=False, indent=2)


_CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1c2024;--mute:#60656c;--line:#dcdfe3;
--critical:#a3123a;--high:#b93815;--medium:#8a5a00;--low:#1c6386;--unknown:#60656c}
@media(prefers-color-scheme:dark){:root{--bg:#15171a;--fg:#e8eaed;--mute:#a2a8b0;--line:#33383e;
--critical:#ff7d9c;--high:#ff9470;--medium:#eab54e;--low:#74bfe4;--unknown:#a2a8b0}}
body{margin:0 auto;max-width:900px;padding:32px 20px;background:var(--bg);color:var(--fg);
font:16px/1.6 system-ui,"Apple SD Gothic Neo","Malgun Gothic",sans-serif;overflow-wrap:anywhere}
h1{font-size:24px;margin:0}h2{font-size:18px;margin:32px 0 8px}h3{font-size:16px;margin:0}
.mute{color:var(--mute);font-size:14px}.counts{display:flex;flex-wrap:wrap;gap:8px 24px;margin:16px 0}
.counts b{font-size:24px;margin-right:6px}article{border-top:1px solid var(--line);padding:16px 0}
section+section{border-top:3px solid var(--line);margin-top:40px}article p{margin:4px 0}code{font-family:ui-monospace,Consolas,monospace;font-size:14px}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}
.low{color:var(--low)}.unknown{color:var(--unknown)}a{color:inherit}ul{margin:8px 0;padding-left:20px}
"""


def _totals(*reports: Report) -> str:
    counts = Counter(f.severity for r in reports for f in r.findings)
    return "".join(
        f'<span class="{s}"><b>{counts[s]}</b>{SEVERITY_KO[s]}</span>' for s in SEVERITIES if counts[s] or s != "unknown"
    )


def _target_html(report: Report, index: int) -> str:
    articles = []
    for f in report.findings:
        refs = "".join(
            f'<li><a href="{escape(r["url"])}" rel="noreferrer">{escape(r["id"])}</a> '
            f'<span class="{r["severity"]}">{SEVERITY_KO[r["severity"]]}</span> {escape(r["summary"])}'
            f"{' (수정: ' + escape(r['fixed']) + ')' if r['fixed'] else ''}</li>"
            for r in f.refs
        )
        articles.append(
            f'<article><h3><span class="{f.severity}">{SEVERITY_KO[f.severity]}</span> {escape(f.title)}</h3>'
            f'<p class="mute">{CATEGORY_KO[f.category]} · {"확인됨" if f.confirmed else "의심, 직접 확인 필요"}'
            f"{' · ' + escape(f.cwe) if f.cwe else ''}</p><p><code>{escape(f.location)}</code></p>"
            + (f"<p><code>{escape(f.detail)}</code></p>" if f.detail else "")
            + (f"<ul>{refs}</ul>" if refs else "")
            + f"<p>해결: {escape(f.fix)}</p></article>"
        )
    sections = "".join(
        f"<h3>{title}</h3><ul>{''.join(f'<li>{escape(i)}</li>' for i in items)}</ul>"
        for title, items in (("검사 실패", report.errors), ("검사한 것", report.checked), ("알아둘 점", report.notices))
        if items
    )
    return (
        f'<section id="t{index}"><h2>{escape(report.target)}</h2><div class="counts">{_totals(report)}</div>'
        f"<p>{escape(_verdict(report))}</p>{''.join(articles)}{sections}</section>"
    )


def to_html(reports: list[Report]) -> str:
    now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    overview = ""
    if len(reports) > 1:
        items = "".join(
            f'<li><a href="#t{i}">{escape(r.target)}</a><br>{_summary(r)}{" (검사 불완전)" if r.errors else ""}</li>'
            for i, r in enumerate(reports)
        )
        overview = f'<div class="counts">{_totals(*reports)}</div><h2>점검 대상 {len(reports)}곳</h2><ul>{items}</ul>'
    return (
        '<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>보안 점검 결과</title><style>{_CSS}</style></head><body><h1>보안 점검 결과</h1>"
        f'<p class="mute">{now}</p>{overview}'
        f"{''.join(_target_html(r, i) for i, r in enumerate(reports))}</body></html>"
    )
