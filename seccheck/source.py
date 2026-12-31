"""소스 폴더 점검. 모든 파일은 읽기 모드로만 연다."""

from __future__ import annotations

import os
import re
from collections import Counter
from pathlib import Path

from . import code_js, code_multi, code_py, deps, gitindex, secrets
from .model import Finding, Report

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "venv", ".venv", "env",
    "site-packages", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
    ".next", ".nuxt", ".svelte-kit", "coverage", ".cache", "target", "obj", ".gradle",
}  # fmt: skip
JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"}
HTML_SUFFIXES = {".html", ".htm"}
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".7z", ".exe", ".dll",
    ".so", ".dylib", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".webm", ".pyc",
    ".sqlite", ".db", ".jar", ".class", ".wasm", ".bin", ".map",
}  # fmt: skip
MAX_BYTES = 1_000_000
IGNORE_MARK = "seccheck: ignore"
_LOCK_NAMES = set(deps._LOCKS)


def language(suffix: str) -> str | None:
    if suffix == ".py":
        return "Python"
    if suffix in HTML_SUFFIXES:
        return "HTML"
    return "JS/TS" if suffix in JS_SUFFIXES else code_multi.SUFFIXES.get(suffix)


def walk(root: Path) -> tuple[list[Path], list[str]]:
    """(파일 목록, 건너뛴 폴더). 대상 폴더 밖을 읽지 않도록 심볼릭 링크는 따라가지 않는다."""
    files, skipped = [], []
    for folder, dirs, names in os.walk(root, followlinks=False):
        skipped += [Path(folder, d).relative_to(root).as_posix() for d in dirs if d in SKIP_DIRS]
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder, name)
            if path.is_file() and not path.is_symlink():
                files.append(path)
    return files, sorted(skipped)


def _line(text: str, number: int) -> str:
    lines = text.splitlines()
    return lines[number - 1] if number <= len(lines) else ""


def scan_file(path: Path, rel: str, text: str, report: Report) -> int:
    """파일 하나를 점검하고 무시 표시로 제외된 건수를 돌려준다."""
    suffix = path.suffix.lower()
    found = []  # (규칙, 설명, 줄)
    if suffix == ".py":
        try:
            found += [(rule, code_py.RULES[rule], n) for rule, n in code_py.scan(text)]
        except (SyntaxError, ValueError, RecursionError):
            report.errors.append(f"{rel}: Python 구문을 해석하지 못해 코드 점검을 건너뛰었습니다.")
    if suffix in code_multi.SUFFIXES:
        hits = code_multi.scan(text, code_multi.SUFFIXES[suffix])
        found += [(rule, code_multi.RULES[rule], n) for rule, n in hits]
    if suffix in JS_SUFFIXES:
        found += [(rule, code_js.RULES[rule], n) for rule, n in code_js.scan(text)]
    elif suffix in HTML_SUFFIXES | code_multi.TEMPLATES:
        found += [(rule, code_js.RULES[rule], n) for rule, n in code_js.scan(code_js.script_only(text))]

    ignored = 0
    for rule, info, number in found:
        source = _line(text, number)
        if IGNORE_MARK in source:
            ignored += 1
            continue
        severity, title, fix, cwe = info
        report.findings.append(
            Finding("code", rule, severity, title, f"{rel}:{number}", source.strip()[:160], fix, cwe)
        )

    if path.name not in _LOCK_NAMES:
        is_env = path.name.startswith(".env")
        for kind, severity, number, masked in secrets.scan(text):
            if IGNORE_MARK in _line(text, number):
                ignored += 1
                continue
            if is_env:
                continue  # .env는 비밀값을 두는 자리다. 저장소에 올라가는지만 따로 본다.
            report.findings.append(
                Finding(
                    "secret", "hardcoded-secret", severity, f"코드에 노출된 {kind}", f"{rel}:{number}", masked,
                    "키를 폐기하고 새로 발급한 뒤 환경 변수로 옮기세요. 커밋 기록에도 남아 있는지 확인하세요.",
                    "CWE-798",
                )
            )  # fmt: skip
    return ignored


def _env_ignored(env_file: Path, root: Path) -> bool:
    folder = env_file.parent
    while True:
        gitignore = folder / ".gitignore"
        if gitignore.is_file() and not gitignore.is_symlink():
            text = gitignore.read_text(encoding="utf-8", errors="replace")
            for line in text.splitlines():
                pattern = line.strip().strip("/").removeprefix("**/")
                if pattern and re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), env_file.name):
                    return True
        if folder == root:
            return False
        folder = folder.parent


def _env_tracked(env_file: Path, root: Path) -> bool | None:
    """Git에 올라가 있으면 True. 저장소 정보를 읽을 수 없으면 None."""
    folder = env_file.parent
    while True:
        git_dir = folder / ".git"
        if git_dir.exists() or git_dir.is_symlink():
            tracked = gitindex.tracked_files(git_dir)
            return None if tracked is None else env_file.relative_to(folder).as_posix() in tracked
        if folder == root:
            return None
        folder = folder.parent


def scan(root: Path, db_path: Path, with_deps: bool = True) -> Report:
    root = root.resolve()
    report = Report(target=str(root))
    files, skipped = walk(root)
    languages, texts = Counter(), 0
    ignored, scripts = 0, {}

    for path in files:
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        if suffix in BINARY_SUFFIXES:
            continue
        lang = language(suffix)
        is_code = lang is not None
        try:
            if path.stat().st_size > MAX_BYTES:
                if path.name not in _LOCK_NAMES:
                    report.notices.append(f"{rel}: 1MB가 넘어 건너뛰었습니다.")
                continue
            data = path.read_bytes()
        except OSError as exc:
            report.errors.append(f"{rel}: 읽지 못했습니다 ({exc.strerror}).")
            continue
        if b"\0" in data[:4096]:
            continue
        text = data.decode("utf-8-sig", errors="replace")
        texts += 1

        if path.name.startswith(".env") and not re.search(r"(example|sample|template|dist)$", path.name):
            tracked = _env_tracked(path, root)
            if tracked is None:
                report.notices.append(f"{rel}: 폴더 안에서 Git 정보를 읽을 수 없어 이미 커밋된 파일인지 확인하지 못했습니다.")
            if tracked:
                report.findings.append(
                    Finding(
                        "secret", "env-tracked", "high", ".env 파일이 Git에 올라가 있음", rel, "",
                        "안의 키를 모두 새로 발급하고 'git rm --cached'로 추적을 끊으세요. "
                        ".gitignore에 적는 것만으로는 빠지지 않습니다.", "CWE-538", confirmed=True,
                    )
                )  # fmt: skip
            elif not _env_ignored(path, root):
                report.findings.append(
                    Finding(
                        "secret", "env-not-ignored", "medium", ".env 파일이 .gitignore에 없음", rel, "",
                        ".gitignore에 .env를 추가하고, 이미 커밋했다면 안의 키를 모두 교체하세요.", "CWE-538",
                    )
                )  # fmt: skip
        if suffix in HTML_SUFFIXES | code_multi.TEMPLATES:
            for m in re.finditer(r"<script\b[^>]*?\bsrc\s*=\s*['\"]?([^'\"\s>]+)", text, re.I):
                if package := deps.package_from_script_url(m.group(1)):
                    scripts.setdefault(package, []).append(rel)
        if re.search(r"\.min\.(js|html)$", path.name):
            is_code = False
            if package := deps.package_from_script_url(path.name):
                scripts.setdefault(package, []).append(rel)
        elif is_code:
            languages[lang] += 1
        # 압축된 파일은 코드 규칙이 의미가 없어 비밀키만 본다.
        ignored += scan_file(path if is_code else path.with_suffix(".txt") if suffix else path, rel, text, report)

    breakdown = f" ({', '.join(f'{k} {n}' for k, n in languages.most_common())})" if languages else ""
    report.checked.append(f"소스 {languages.total()}개를 코드 규칙으로 점검{breakdown}")
    report.checked.append(f"텍스트 파일 {texts}개에서 노출된 비밀키 점검")
    if with_deps:
        found = deps.collect(root, files, report)
        for package, places in scripts.items():
            found.setdefault(package, []).extend(places)
        deps.check(found, db_path, report)
        if not found:
            report.notices.append("버전을 확인할 수 있는 의존성이 없어 취약점 DB 대조는 하지 않았습니다.")
    else:
        report.notices.append("--no-deps 옵션으로 의존성 검사를 건너뛰었습니다.")
    if ignored:
        report.notices.append(f"'{IGNORE_MARK}' 표시로 {ignored}건을 제외했습니다.")
    if skipped := [d for d in skipped if not d.endswith((".git", "__pycache__"))]:
        sample = ", ".join(skipped[:5]) + (" ..." if len(skipped) > 5 else "")
        report.notices.append(f"외부 코드/빌드 결과로 보이는 폴더 {len(skipped)}개는 열어보지 않았습니다 ({sample}).")
    report.sort()
    return report
