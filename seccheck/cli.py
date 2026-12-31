"""명령줄 진입점.

종료 코드: 0 기준 이상 문제 없음 / 1 문제 발견 / 2 검사 실패 또는 불완전
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from . import __version__, osvdb, quick, report as output, source, web
from .model import SEVERITIES, Report, severity_rank


COMMANDS = ("check", "update-db", "code", "web")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seccheck", description="읽기 전용 보안 자동 점검기. 대상을 수정하거나 공격하지 않습니다."
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--db", type=Path, default=osvdb.default_path(), help="취약점 DB 파일 위치")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="간단 실행: 주소나 폴더를 넣으면 알아서 점검 (check는 생략 가능)")
    check.add_argument("targets", nargs="+", metavar="주소나_폴더")
    check.add_argument("--owned", action="store_true", help="본인 사이트일 때만: 노출 파일까지 확인")
    check.add_argument("--no-open", action="store_true", help="보고서를 브라우저로 열지 않기")

    update = sub.add_parser("update-db", help="알려진 취약점 DB 내려받기/갱신")
    update.add_argument("--only", choices=osvdb.ECOSYSTEMS, nargs="+", help="고른 생태계만 갱신")

    out = argparse.ArgumentParser(add_help=False)
    out.add_argument("--json", type=Path, metavar="파일", help="JSON 보고서 저장")
    out.add_argument("--html", type=Path, metavar="파일", help="HTML 보고서 저장")
    out.add_argument(
        "--fail-on", choices=SEVERITIES[:4], default="high", help="종료 코드 1을 내는 최소 심각도 (기본 high)"
    )
    code = sub.add_parser("code", parents=[out], help="소스 폴더 점검 (JS/TS, Python, PHP, Java/Kotlin, Go, Ruby, C#)")
    code.add_argument("paths", type=Path, nargs="+", metavar="폴더")
    code.add_argument("--no-deps", action="store_true", help="의존성 검사 건너뛰기")
    site = sub.add_parser("web", parents=[out], help="웹사이트 수동 점검")
    site.add_argument("urls", nargs="*", metavar="주소")
    site.add_argument("--list", type=Path, metavar="파일", help="한 줄에 주소 하나씩 적은 목록 파일. 주소 뒤에 /admin.html 처럼 화면을 더 적을 수 있음")
    site.add_argument("--path", action="append", default=[], metavar="경로", help="함께 점검할 다른 화면 (예: /admin.html). 여러 번 쓸 수 있음")
    site.add_argument("--owned", action="store_true", help="본인 사이트일 때만: 노출 파일까지 확인")
    return parser


def exit_code(reports: list[Report], fail_on: str) -> int:
    limit = severity_rank(fail_on)
    # 심각도를 모르는 '알려진 취약점'은 안전하다고 볼 수 없으므로 실패로 친다.
    if any(severity_rank(f.severity) <= limit or f.severity == "unknown" for r in reports for f in r.findings):
        return 1
    return 2 if any(r.errors for r in reports) else 0


def _read_list(path: Path) -> list[tuple[str, list[str]]]:
    """'주소 /경로1 /경로2  # 메모' 형식의 줄을 읽는다."""
    lines = (re.sub(r"(^|\s)#.*", "", line).split() for line in path.read_text(encoding="utf-8-sig").splitlines())
    return [(words[0], words[1:]) for words in lines if words]


def _show(results: list[Report]) -> None:
    try:
        print(output.to_text(results, color=sys.stdout.isatty()), flush=True)
    except BrokenPipeError:  # 'seccheck ... | head'
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _check(targets: list[str], db: Path, owned: bool, open_browser: bool) -> int:
    try:
        results = quick.run(targets, db, owned)
        _show(results)
        print(f"\n보고서: {quick.save_report(results, open_browser)}")
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2
    return exit_code(results, "high")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # Windows 한글 콘솔에서 출력이 깨지지 않게 한다.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    argv = sys.argv[1:] if argv is None else argv
    try:
        if not argv and sys.stdin and sys.stdin.isatty():
            targets, owned = quick.ask()
            return _check(targets, osvdb.default_path(), owned, open_browser=True) if targets else 0
    except (KeyboardInterrupt, EOFError):
        print()
        return 0
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv = ["check", *argv]
    args = _parser().parse_args(argv)
    try:
        if args.command == "check":
            return _check(args.targets, args.db, args.owned, open_browser=not args.no_open and sys.stdout.isatty())
        if args.command == "update-db":
            osvdb.update(args.db, args.only or osvdb.ECOSYSTEMS)
            return 0
        if args.command == "code":
            for path in args.paths:
                if not path.is_dir():
                    raise ValueError(f"폴더가 아닙니다: {path}")
            results = [source.scan(p, args.db, with_deps=not args.no_deps) for p in args.paths]
        else:
            sites = [(url, []) for url in args.urls] + (_read_list(args.list) if args.list else [])
            if not sites:
                raise ValueError("점검할 주소를 입력하거나 --list로 목록 파일을 지정하세요.")
            results = web.scan_many([(url, paths + args.path) for url, paths in sites], args.db, owned=args.owned)
        for path, render in ((args.json, output.to_json), (args.html, output.to_html)):
            if path:
                path.write_text(render(results), encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"오류: {exc}", file=sys.stderr)
        return 2
    _show(results)
    return exit_code(results, args.fail_on)
