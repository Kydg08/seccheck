"""간단 실행: 주소나 폴더만 받아 종류를 알아내고, DB 준비부터 보고서 열기까지 한다."""

from __future__ import annotations

import datetime as dt
import re
import webbrowser
from pathlib import Path

from . import osvdb, report as output, source, web
from .model import Report

REPORT_DIR = Path.home() / "seccheck-reports"


def split_targets(line: str) -> list[str]:
    """입력 한 줄을 대상 목록으로 나눈다. 끌어다 놓은 폴더의 따옴표와 '\\ '도 처리한다."""
    line = line.strip()
    whole = line.strip("'\"").replace("\\ ", " ")
    if whole and Path(whole).expanduser().is_dir():
        return [whole]
    return [a or b or c for a, b, c in re.findall(r"\"([^\"]+)\"|'([^']+)'|(\S+)", line)]


def classify(target: str) -> Path | str:
    """있는 폴더면 Path, 웹 주소면 str. 둘 다 아니면 ValueError."""
    folder = Path(target).expanduser()
    if folder.is_dir():
        return folder
    if re.match(r"(?i)https?://", target):
        return target
    if folder.is_file():
        raise ValueError(f"파일이 아니라 폴더를 넣어 주세요: {target}")
    looks_like_path = re.match(r"[./~\\]|[A-Za-z]:[\\/]", target) or "\\" in target
    host = target.split("/")[0]
    if looks_like_path or not ("." in host or host.split(":")[0] == "localhost"):
        raise ValueError(f"폴더를 찾을 수 없고 웹 주소도 아닙니다: {target}")
    return target


def prepare_db(db_path: Path, ecosystems, log=print) -> None:
    """없거나 오래된 DB만 받는다. 받지 못해도 점검은 계속하고, 결과에 그 사실이 남는다."""
    needed = list(ecosystems)
    try:
        db = osvdb.Database(db_path)
    except osvdb.DatabaseMissing:
        log("처음 실행이라 취약점 DB를 받습니다. 몇 분 걸릴 수 있습니다.")
    else:
        needed = [e for e in needed if e not in db.meta or db.age_days(e) >= osvdb.STALE_DAYS]
        db.close()
    if not needed:
        return
    try:
        osvdb.update(db_path, needed, log)
    except (OSError, ValueError) as exc:
        log(f"DB를 받지 못했습니다. 가지고 있는 것으로 계속합니다: {exc}")


def run(targets: list[str], db_path: Path, owned: bool, log=print) -> list[Report]:
    items = [classify(t) for t in targets]
    sites = [(t, []) for t in items if isinstance(t, str)]
    folders = [t for t in items if isinstance(t, Path)]
    # 웹 점검은 JavaScript 라이브러리만 대조하므로 작은 DB로 충분하다.
    prepare_db(db_path, osvdb.ECOSYSTEMS if folders else ("npm",), log)
    log("점검하는 중...")
    return web.scan_many(sites, db_path, owned) + [source.scan(f, db_path) for f in folders]


def save_report(reports: list[Report], open_browser: bool) -> Path:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORT_DIR / f"{dt.datetime.now():%Y-%m-%d_%H%M%S}.html"
    path.write_text(output.to_html(reports), encoding="utf-8")
    if open_browser:
        webbrowser.open(path.as_uri())
    return path


def ask() -> tuple[list[str], bool]:
    """대상을 물어본다. 빈 입력이면 ([], False)."""
    print("seccheck - 읽기 전용 보안 점검기\n")
    print("점검할 웹 주소를 입력하거나, 폴더를 이 창에 끌어다 놓고 Enter를 누르세요.")
    print("여러 개는 띄어 쓰면 됩니다. 그냥 Enter를 누르면 끝냅니다.\n")
    while targets := split_targets(input("> ")):
        try:
            items = [classify(t) for t in targets]
        except ValueError as exc:
            print(f"{exc}\n")
            continue
        owned = False
        if any(isinstance(t, str) for t in items):
            answer = input("본인 사이트인가요? 노출된 파일(.env 등)까지 확인합니다. (y/N) ")
            owned = answer.strip().lower() in ("y", "yes", "ㅛ", "네", "예")
        return targets, owned
    return [], False
