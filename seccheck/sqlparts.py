"""조립한 SQL에서 '값'이 직접 들어갔는지 가려낸다.

값은 자리표시자(?, $1, :id 등)로 넘기고 열 이름이나 자리표시자 목록만 끼워 넣은 SQL은
위험이 낮다. 값을 직접 끼워 넣은 곳이 하나라도 있으면 그대로 '높음'이다.
"""

from __future__ import annotations

import re

_PLACEHOLDER = re.compile(r"\?(?=[\s,);]|$)|\$\d+\b|(?<![:\w]):[a-z_]\w*|[=(,]\s*@[a-z_]\w*|%s|%\(\w+\)s", re.I)
# 이 뒤에 끼워 넣은 것은 SQL의 값으로 쓰인다.
_VALUE_TAIL = re.compile(
    r"(?:[=<>'\"%+]|\b(?:LIKE|ILIKE|BETWEEN|AND|OR|NOT|LIMIT|OFFSET|THEN|ELSE)|\b(?:IN|VALUES)\s*\([^)]*)\s*$", re.I
)
# 자리표시자를 만들어 넣는 표현: ids.map(() => '?'), "?,".repeat(n), placeholders
_MAKES_PLACEHOLDER = re.compile(r"(['\"`])[?,\s()]*\?[?,\s()]*\1|placeholder|qmarks?\b|question_?marks?", re.I)

HOLE = object()


def only_binds_values(parts: list) -> bool:
    """parts는 문자열 조각(str)과 끼워 넣은 표현((HOLE, 소스))의 순서 목록."""
    before, bound = "", False
    for part in parts:
        if isinstance(part, str):
            before += part
        elif _MAKES_PLACEHOLDER.search(part[1]):
            bound = True
            before += "?"
        elif _VALUE_TAIL.search(before):
            return False
        else:
            before += "x"
    return bound or bool(_PLACEHOLDER.search(before))


_INTERPOLATION = {
    "js": re.compile(r"\$\{"),
    "kotlin": re.compile(r"\$\{|\$[A-Za-z_]\w*"),
    "php": re.compile(r"\{\$|\$\{|\$[A-Za-z_]\w*(?:->\w+|\[[^\]]*\])?"),
    "ruby": re.compile(r"#\{"),
    "csharp": re.compile(r"\{"),
    "percent": re.compile(r"%[+#]?[a-zA-Z]"),
    "none": re.compile(r"(?!)"),
}


def _balanced(code: str, i: int, stops: str) -> int:
    """괄호와 따옴표 짝을 맞추며 stops 중 하나가 나오는 위치까지 간다."""
    depth, quote = 0, ""
    while i < len(code):
        c = code[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif depth == 0 and c in stops:
            return i
        elif c in "'\"`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        i += 1
    return i


def parse(code: str, start: int, style: str) -> list:
    """start 이후 첫 따옴표부터 이어 붙인 문자열 전체를 조각으로 나눈다."""
    m = re.compile(r"['\"`]").search(code, start)
    if not m:
        return []
    joiner = "." if style == "php" else "+"
    parts: list = []
    i = m.start()
    while i < len(code):
        if code[i] in "'\"`":
            quote, i, text = code[i], i + 1, ""
            holes = _INTERPOLATION[style]
            active = quote == "`" if style == "js" else quote != "'" or style == "percent"
            while i < len(code) and code[i] != quote:
                hole = holes.match(code, i) if active else None
                if hole:
                    parts.append(text)
                    text = ""
                    end = hole.end()
                    if "{" in hole.group():
                        end = _balanced(code, end, "}") + 1
                    parts.append((HOLE, code[i:end]))
                    i = end
                    continue
                text += code[i]
                i += 2 if code[i] == "\\" else 1
            parts.append(text)
            i += 1
        else:
            end = _balanced(code, i, joiner + ",;\n")
            parts.append((HOLE, code[i:end]))
            i = end
        after = re.compile(rf"\s*{re.escape(joiner)}=?\s*(?:[@$]*(?=\"))?").match(code, i)
        if not after:
            break
        i = after.end()
    return parts


def grade(code: str, start: int, style: str) -> str:
    """규칙 이름: 값이 직접 들어가면 'sql', 자리표시자로만 넘기면 'sql-bound'."""
    return "sql-bound" if only_binds_values(parse(code, start, style)) else "sql"
