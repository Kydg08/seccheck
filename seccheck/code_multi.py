"""PHP, Java/Kotlin, Go, Ruby, C# 소스 점검. 주석을 지운 뒤 한 줄 패턴으로 찾는다."""

from __future__ import annotations

import re

from .code_js import find, strip_comments

RULES = {
    "eval": ("high", "코드 실행 함수에 변하는 값 전달", "고정된 분기나 안전한 해석기로 바꾸세요.", "CWE-95"),
    "shell": ("high", "셸 명령에 변하는 값 전달", "셸을 거치지 말고 인자를 따로 넘기세요.", "CWE-78"),
    "sql": ("high", "문자열 조립으로 만든 SQL", "준비된 문장(prepared statement)과 매개변수를 쓰세요.", "CWE-89"),
    "sql-bound": ("medium", "SQL 일부를 변수로 조립 (값은 자리표시자로 전달)", "끼워 넣는 열·표 이름이 정해진 목록에서만 오는지 확인하세요.", "CWE-89"),
    "include": ("high", "외부 입력으로 파일 포함", "허용 목록에 있는 파일만 포함하세요.", "CWE-98"),
    "html": ("medium", "변하는 값을 HTML로 그대로 출력 (XSS 의심)", "출력 전에 HTML 이스케이프를 적용하세요.", "CWE-79"),
    "deserialize": ("medium", "안전하지 않은 역직렬화", "외부 입력이라면 JSON 등 안전한 형식을 쓰세요.", "CWE-502"),
    "tls": ("high", "TLS 인증서 검증 끔", "인증서 검증을 다시 켜세요.", "CWE-295"),
    "csrf": ("medium", "CSRF 보호 끔", "쿠키 인증을 쓴다면 CSRF 보호를 켜세요.", "CWE-352"),
    "debug": ("medium", "디버그/오류 화면 켜짐", "운영 환경에서는 끄세요.", "CWE-489"),
    "hash": ("low", "MD5/SHA-1 사용", "비밀번호는 argon2/bcrypt, 무결성은 SHA-256을 쓰세요.", "CWE-328"),
}

_SQL = r"(?i:SELECT\s|INSERT\s+INTO\s|UPDATE\s|DELETE\s+FROM\s)"
_IN = r"\$_(?:GET|POST|REQUEST|COOKIE)\b"
_ESC = r"(?!.*(?:htmlspecialchars|htmlentities|esc_\w+|intval|\(int\)|urlencode|json_encode|strip_tags))"


def _c(*items):
    return [(rule, re.compile(pattern, re.M)) for rule, pattern in items]


_JVM = _c(
    ("sql", rf"\b(?:execute\w*|create(?:Native)?Query|prepareStatement|query\w*|update)\(\s*\"{_SQL}[^\"\n]*\"\s*\+\s*(?!\s*\")"),
    ("sql", rf"\b\w*(?i:sql|query)\w*\s*=\s*\"{_SQL}[^\"\n]*\"\s*\+\s*[A-Za-z_]"),
    ("sql", rf"\b(?:execute\w*|createNativeQuery|rawQuery)\(\s*\"{_SQL}[^\"\n]*\$\{{?\w"),
    ("shell", r"getRuntime\(\)\s*\.exec\(\s*(?:\"[^\"\n]*\"\s*\+|[a-z]\w*\s*\+)"),
    ("deserialize", r"\bnew\s+ObjectInputStream\(|(?<!val )\bObjectInputStream\([^)\n]+\)\.readObject"),
    ("tls", r"\bNoopHostnameVerifier\b(?!;)|\bALLOW_ALL_HOSTNAME_VERIFIER\b(?!;)"),
    ("csrf", r"\bcsrf\(\)\s*\.disable\(\)|\bcsrf\(\s*\w+\s*->\s*\w+\.disable\(\)|\bcsrf\(\s*\w*CsrfConfigurer::disable|\bcsrf\s*\{\s*(?:it\.)?disable\(\)"),
    ("html", r"<%=\s*request\.getParameter"),
    ("hash", r"MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\""),
)

_LANGS = {
    "PHP": _c(
        ("sql", rf"\"\s*{_SQL}[^\"\n]*(?i:\bWHERE\b|\bVALUES\b|\bSET\b)[^\"\n]*\{{?\$(?!wpdb\b|table|this->table)\w"),
        ("sql", rf"(['\"])\s*{_SQL}(?:(?!\1).)*(?i:\bWHERE\b|\bVALUES\b|\bSET\b)(?:(?!\1).)*\1\s*\.\s*\$"),
        ("shell", r"(?<![\w>:$])(?:shell_exec|system|passthru|exec|popen|proc_open)\((?!.*escapeshell)[^)\n]*\$"),
        ("eval", r"(?<![\w>:$])(?:eval|assert)\(\s*[^)\n]*\$"),
        ("include", rf"\b(?:include|require)(?:_once)?\b[^;\n]*{_IN}"),
        ("html", rf"(?:\becho\b|\bprint\b|<\?=){_ESC}[^;\n]*{_IN}"),
        ("html", r"\{!!\s*\$"),
        ("deserialize", r"(?<![\w>:$])unserialize\((?!.*allowed_classes)[^)\n]*\$"),
        ("tls", r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*(?:,|=>)\s*(?i:false|0)\b"),
        ("debug", r"ini_set\(\s*['\"]display_errors['\"]\s*,\s*['\"]?(?i:1|on|true)\b|['\"]WP_DEBUG['\"]\s*,\s*true"),
        ("hash", r"(?<![\w>:$])(?:md5|sha1)\([^)\n]*(?i:pass|pwd)"),
    ),
    "Java": _JVM,
    "Kotlin": _JVM,
    "Go": _c(
        ("sql", rf"\.(?:Query|QueryRow|Exec|Raw)(?:Context)?\([^\n]*(?:fmt\.Sprintf\(\s*[\"`]\s*{_SQL}|\"{_SQL}[^\"\n]*\"\s*\+)"),
        ("sql", rf"\b\w*(?i:sql|query)\w*\s*:?=\s*fmt\.Sprintf\(\s*[\"`]\s*{_SQL}[^\n]*%[sv]"),
        ("shell", r"exec\.Command(?:Context)?\([^\n]*\"(?:sh|bash|/bin/sh|/bin/bash|cmd)\"\s*,\s*\"(?:-c|/[cC])\"\s*,\s*(?!\"[^\"\n]*\"\s*\))"),
        ("html", r"\btemplate\.HTML\(\s*(?![\"`])"),
        ("tls", r"\bInsecureSkipVerify\s*[:=]\s*true\b"),
        ("hash", r"\b(?:md5|sha1)\.(?:New|Sum)\("),
    ),
    "Ruby": _c(
        ("sql", r"\.(?:where|order|find_by_sql|execute|exec_query|having|joins|group|pluck)\(?\s*\"[^\"\n]*#\{"),
        ("shell", r"(?<![\w.])(?:system|exec|spawn)\(?\s*\"[^\"\n]*#\{|^[^\"'\n]*`[^`\n]*#\{[^`\n]*`|%x[\(\[{][^\n]*#\{"),
        ("eval", r"(?<![\w.])(?:eval|instance_eval|class_eval)\(?\s*[^\n]*\bparams\b|\.constantize\b(?<=params)"),
        ("html", r"\bparams\[[^\n]*\.html_safe|\braw\(?\s*params\b|\"[^\"\n]*#\{[^\"\n]*\"\.html_safe"),
        ("deserialize", r"\bMarshal\.load\(|\bYAML\.(?:unsafe_)?load\(\s*(?!File)"),
        ("tls", r"(?<![!=]= )(?:OpenSSL::SSL::|(?<!:))VERIFY_NONE\b|\bverify(?:_ssl)?:\s*false\b"),
        ("csrf", r"\bskip_before_action\s+:verify_authenticity_token"),
        ("hash", r"\bDigest::(?:MD5|SHA1)\b"),
    ),
    "C#": _c(
        ("sql", rf"(?:SqlCommand|(?:FromSql|ExecuteSql|SqlQuery)Raw(?:Async)?(?:<\w+>)?|Execute(?:Async)?|Query(?:Async)?(?:<\w+>)?)\(\s*(?:\$@?\"\s*{_SQL}[^\"\n]*\{{|@?\"\s*{_SQL}[^\"\n]*\"\s*\+)"),
        ("sql", rf"\b\w*(?i:sql|query|CommandText)\w*\s*=\s*(?:\$@?\"\s*{_SQL}[^\"\n]*\{{|@?\"\s*{_SQL}[^\"\n]*\"\s*\+\s*[A-Za-z_])"),
        ("shell", r"\bProcess\.Start\(\s*(?:\$\"[^\"\n]*\{|[^)\n]*\"\s*\+)"),
        ("html", r"\bHtml\.Raw\(\s*(?!\"[^\"\n]*\"\s*\))"),
        ("deserialize", r"\bnew\s+(?:BinaryFormatter|LosFormatter|SoapFormatter|NetDataContractSerializer)\b|TypeNameHandling\.(?:All|Auto|Objects)\b"),
        ("tls", r"DangerousAcceptAnyServerCertificateValidator|ServerCertificate\w*Callback\s*\+?=[^;\n]*(?:=>\s*true|return\s+true)"),
        ("hash", r"\b(?:MD5|SHA1)\.(?:Create|HashData)\("),
    ),
}  # fmt: skip

SUFFIXES = {
    ".php": "PHP", ".phtml": "PHP", ".java": "Java", ".jsp": "Java", ".kt": "Kotlin", ".kts": "Kotlin",
    ".go": "Go", ".rb": "Ruby", ".erb": "Ruby", ".rake": "Ruby", ".cs": "C#", ".cshtml": "C#", ".razor": "C#",
}  # fmt: skip
_SQL_STYLE = {"PHP": "php", "Java": "none", "Kotlin": "kotlin", "Go": "percent", "Ruby": "ruby", "C#": "csharp"}
# HTML과 섞어 쓰는 파일. 안에 든 <script>는 JavaScript 규칙으로도 본다.
TEMPLATES = {".php", ".phtml", ".jsp", ".erb", ".cshtml", ".razor"}


def _strip_hash_comments(text: str) -> str:
    """'#' 로 시작하는 줄 주석. #{...}와 #[속성]은 남긴다."""
    return re.sub(r"^(\s*)#(?![{\[!]).*$", r"\1", text, flags=re.M)


def scan(text: str, language: str) -> list[tuple[str, int]]:
    if language == "Ruby":  # Ruby에는 // 주석이 없다
        code = _strip_hash_comments(text)
    else:
        code = strip_comments(_strip_hash_comments(text) if language == "PHP" else text)
    return find(code, _LANGS[language], _SQL_STYLE[language])
