"""코드에 들어간 비밀키 찾기. 찾은 값은 항상 가려서 보고한다."""

from __future__ import annotations

import re

PATTERNS = [
    ("AWS 액세스 키", "critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub 토큰", "critical", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("Slack 토큰", "critical", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}")),
    ("Stripe 운영 키", "critical", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b")),
    ("Anthropic/OpenAI API 키", "critical", re.compile(r"\bsk-(?:ant-|proj-)[A-Za-z0-9_-]{32,}")),
    ("npm 토큰", "critical", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("개인키", "critical", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("Google API 키", "medium", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("비밀번호가 들어간 접속 주소", "high", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@'\"]*:[^\s@'\"${}<>]{3,}@")),
]
_ASSIGN = re.compile(
    r"""(?i)\b[\w-]*(?:password|passwd|secret|api_?key|access_?token|private_?key)[\w-]*['"]?\s*[:=]\s*(['"])([^'"\s]{8,})\1"""
)
_PLACEHOLDER = re.compile(
    r"(?i)example|sample|changeme|change_me|placeholder|your|dummy|test|xxx|\*\*\*|<|\$\{|\{\{|process\.env|localhost|:password@|:pass@"
)


def mask(value: str) -> str:
    return f"{value[:4]}{'*' * 8} ({len(value)}자)"


def scan(text: str) -> list[tuple[str, str, int, str]]:
    """[(종류, 심각도, 줄, 가린 값)]"""
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        for kind, severity, pattern in PATTERNS:
            m = pattern.search(line)
            if m and not (severity == "high" and _PLACEHOLDER.search(m.group())):
                hits.append((kind, severity, number, mask(m.group())))
                break
        else:
            m = _ASSIGN.search(line)
            # 숫자와 글자가 섞인 값만 본다. 'passwordField' 같은 이름은 제외된다.
            if m and not _PLACEHOLDER.search(m.group(2)) and re.search(r"\d", m.group(2)) and re.search(r"[A-Za-z]", m.group(2)):
                hits.append(("하드코딩된 비밀값 의심", "medium", number, "값은 표시하지 않음"))
    return hits
