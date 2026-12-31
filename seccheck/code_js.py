"""JavaScript/TypeScript 소스 점검. 주석을 지운 뒤 패턴으로 찾는다."""

from __future__ import annotations

import re

from . import sqlparts

RULES = {
    "eval": ("high", "eval/new Function에 변하는 값 전달", "JSON.parse나 명시적 분기로 바꾸세요.", "CWE-95"),
    "shell": ("high", "셸 명령에 변하는 값 전달", "execFile/spawn에 인자를 배열로 넘기세요.", "CWE-78"),
    "sql": ("high", "문자열 조립으로 만든 SQL", "자리표시자(?, $1)와 매개변수를 쓰세요.", "CWE-89"),
    "sql-bound": ("medium", "SQL 일부를 변수로 조립 (값은 자리표시자로 전달)", "끼워 넣는 열·표 이름이 정해진 목록에서만 오는지 확인하세요.", "CWE-89"),
    "html": ("medium", "변하는 값을 HTML로 삽입 (XSS 의심)", "textContent를 쓰거나 DOMPurify로 정화하세요.", "CWE-79"),
    "tls": ("high", "TLS 인증서 검증 끔", "인증서 검증을 다시 켜세요.", "CWE-295"),
    "cors": ("medium", "모든 출처에 CORS 허용", "허용할 출처를 명시하세요.", "CWE-942"),
    "jwt": ("high", "JWT 'none' 알고리즘 허용", "algorithms를 실제 쓰는 값으로 고정하세요.", "CWE-347"),
    "cookie": ("medium", "쿠키 보호 속성 끔", "httpOnly와 secure를 켜세요.", "CWE-1004"),
}

_SQL = r"(?:SELECT\s|INSERT\s+INTO\s|UPDATE\s|DELETE\s+FROM\s|DROP\s)"
_PATTERNS = [
    ("eval", re.compile(r"(?<![\w.$])(?:window\.|globalThis\.)?eval\(\s*(?!['\"][^'\"]*['\"]\s*\)|\))")),
    ("eval", re.compile(r"\bnew\s+Function\(\s*(?!\)|(?:['\"][^'\"]*['\"]\s*,?\s*)+\))")),
    ("shell", re.compile(r"(?<![\w.$])(?:child_process\.|cp\.)?exec(?:Sync)?\(\s*(?:`[^`]*\$\{|['\"][^'\"\n]*['\"]\s*\+)")),
    ("sql", re.compile(rf"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|all|get|run)\(\s*`\s*{_SQL}[^`]*\$\{{", re.I)),
    ("sql", re.compile(rf"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|all|get|run)\(\s*(['\"])\s*{_SQL}(?:(?!\1).)*\1\s*\+", re.I)),
    ("html", re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*(?!\s*(?:''|\"\"|``|'[^'\n]*'\s*(?:;|$)|\"[^\"\n]*\"\s*(?:;|$)|`[^`$]*`\s*(?:;|$)))", re.M)),
    ("html", re.compile(r"\.insertAdjacentHTML\(\s*['\"]\w+['\"]\s*,\s*(?!'[^'\n]*'\s*\)|\"[^\"\n]*\"\s*\)|`[^`$]*`\s*\))")),
    ("html", re.compile(r"\bdocument\.write(?:ln)?\(\s*(?!'[^'\n]*'\s*\)|\"[^\"\n]*\"\s*\)|`[^`$]*`\s*\))")),
    ("html", re.compile(r"\bdangerouslySetInnerHTML\s*=")),
    ("html", re.compile(r"\sv-html\s*=|\{@html\s")),
    ("tls", re.compile(r"\brejectUnauthorized\s*:\s*false\b")),
    ("tls", re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED['\"]?\]?\s*=\s*['\"]?0")),
    ("cors", re.compile(r"(?<![\w.$])cors\(\s*\)|Access-Control-Allow-Origin['\"]\s*[,:]\s*['\"]\*['\"]")),
    ("cors", re.compile(r"(?<![\w.$])cors\(\s*\{[^}]*\borigin\s*:\s*(?:['\"]\*['\"]|true\b)")),
    ("jwt", re.compile(r"\balgorithms?\s*:\s*\[?[^\]\n]*['\"]none['\"]")),
    ("cookie", re.compile(r"\bhttpOnly\s*:\s*false\b")),
]


def strip_comments(text: str) -> str:
    """주석을 공백으로 바꾼다. 줄 번호와 문자열 내용은 유지된다."""
    out, i, n, quote = [], 0, len(text), ""
    while i < n:
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == quote or (c == "\n" and quote != "`"):
                quote = ""
        elif c in "'\"`":
            quote = c
            out.append(c)
        # 앞이 ':'나 '\'이면 URL이나 정규식의 일부로 본다.
        elif text.startswith("//", i) and (i == 0 or text[i - 1] not in ":\\"):
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append(re.sub(r"[^\n]", " ", text[i:end]))
            i = end
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def script_only(html: str) -> str:
    """HTML에서 인라인 <script> 내용만 남기고 나머지는 공백으로 바꾼다."""
    out, last = [], 0
    for m in re.finditer(r"(<script\b[^>]*>)(.*?)</script\s*>", html, re.I | re.S):
        out.append(re.sub(r"[^\n]", " ", html[last : m.start(2)]))
        out.append(m.group(2))
        last = m.end(2)
    out.append(re.sub(r"[^\n]", " ", html[last:]))
    return "".join(out)


def scan(text: str) -> list[tuple[str, int]]:
    code = strip_comments(text)
    return find(code, _PATTERNS, "js")


def find(code: str, patterns: list, style: str) -> list[tuple[str, int]]:
    hits = set()
    for rule, pattern in patterns:
        for m in pattern.finditer(code):
            name = sqlparts.grade(code, m.start(), style) if rule == "sql" else rule
            hits.add((name, code.count("\n", 0, m.start()) + 1))
    # 같은 줄이 두 패턴에 걸려 판정이 갈리면 위험한 쪽만 남긴다.
    hits -= {("sql-bound", line) for rule, line in hits if rule == "sql"}
    return sorted(hits, key=lambda h: h[1])
