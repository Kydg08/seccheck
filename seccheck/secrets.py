"""코드에 들어간 비밀키 찾기. 찾은 값은 항상 가려서 보고한다."""

from __future__ import annotations

import base64
import json
import re

PATTERNS = [
    ("AWS 액세스 키", "critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub 토큰", "critical", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("Slack 토큰", "critical", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}")),
    ("Stripe 운영 키", "critical", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b")),
    ("Anthropic/OpenAI API 키", "critical", re.compile(r"\bsk-(?:ant-|proj-)[A-Za-z0-9_-]{32,}")),
    ("npm 토큰", "critical", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("디스코드 봇 토큰", "critical", re.compile(r"(?<![\w.-])[MNO][A-Za-z\d_-]{23,27}\.[\w-]{6}\.[\w-]{27,40}(?![\w-])")),
    ("구글 로그인 Client Secret", "critical", re.compile(r"\bGOCSPX-[\w-]{28}(?![\w-])")),
    ("Supabase 비밀 키", "critical", re.compile(r"\bsb_secret_[\w-]{20,}")),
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


_JWT = re.compile(r"\beyJ[\w-]+\.(eyJ[\w-]+)\.[\w-]{20,}")


def _supabase_service_key(line: str) -> str | None:
    """예전 형식의 Supabase 키는 JWT다. 공개해도 되는 anon 키는 빼고 service_role만 찾는다."""
    for m in _JWT.finditer(line):
        payload = m.group(1)
        try:
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except ValueError:
            continue
        if isinstance(claims, dict) and claims.get("role") == "service_role":
            return m.group()
    return None


def mask(value: str) -> str:
    return f"{value[:4]}{'*' * 8} ({len(value)}자)"


def scan(text: str) -> list[tuple[str, str, int, str]]:
    """[(종류, 심각도, 줄, 가린 값)]"""
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        if key := _supabase_service_key(line):
            hits.append(("Supabase 비밀 키(service_role)", "critical", number, mask(key)))
            continue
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
