"""정기 점검 실행기. 로그에는 주소와 취약점 내용을 쓰지 않고 건수만 남긴다."""

import contextlib
import io
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from seccheck import cli, web
from seccheck.model import SEVERITY_KO

# 오류 문장에는 주소가 들어 있으므로 그대로 쓰지 않고, 정해 둔 이름으로만 바꿔서 보여준다.
REASONS = [
    (r"다른 사이트\(", "다른 사이트로 이동함"),
    (r"리다이렉트가 너무", "이동이 끝없이 반복됨"),
    (r"인증서 오류", "인증서 문제"),
    (r"주소를 입력하세요|아이디나 비밀번호|unknown url|control characters|codec|nonnumeric port|Invalid", "주소 형식이 잘못됨"),
    (r"(?i)name or service|no address|name resolution|getaddrinfo|label (?:empty|too long)", "없는 주소"),
    (r"(?i)timed out|timeout", "응답 없음 (시간 초과)"),
    (r"(?i)refused|unreachable|no route", "접속 거부 또는 연결 불가"),
    (r"(?i)reset|disconnected|closed|EOF|ssl", "연결이 중간에 끊김"),
    (r"취약점 DB", "취약점 DB 문제"),
]


def reason(target: str, error: str) -> str:
    if web._is_local(target if "://" in target else f"https://{target}"):
        return "내부망 주소라 GitHub에서 접속할 수 없음"
    if m := re.search(r"오류 (\d{3})를", error):
        return f"서버가 오류 {m.group(1)}로 응답"
    return next((label for pattern, label in REASONS if re.search(pattern, error)), "기타")


folder = Path(sys.argv[1])
sites, result = folder / "sites.txt", folder / "report.json"
sites.write_text(os.environ["SITES"], encoding="utf-8")

hidden = io.StringIO()
with contextlib.redirect_stdout(hidden), contextlib.redirect_stderr(hidden):
    code = cli.main(["web", "--list", str(sites), "--json", str(result), "--html", str(folder / "report.html")])

if not result.is_file():
    sys.exit("점검을 시작하지 못했습니다. Secret 'SITES'의 형식을 확인하세요.")

lines = ["| 사이트 | " + " | ".join(SEVERITY_KO.values()) + " | 상태 |", "|---" * (len(SEVERITY_KO) + 2) + "|"]
for number, report in enumerate(json.loads(result.read_text(encoding="utf-8"))["reports"], 1):
    counts = Counter(f["severity"] for f in report["findings"])
    reasons = sorted({reason(report["target"], e) for e in report["errors"]})
    status = f"검사 불완전: {', '.join(reasons)}" if reasons else "완료"
    lines.append(f"| {number}번째 | " + " | ".join(str(counts[s]) for s in SEVERITY_KO) + f" | {status} |")
lines += ["", "자세한 내용은 내 컴퓨터에서 `python -m seccheck web 주소`로 확인하세요."]
text = "\n".join(lines)
print(text)
if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(summary, "a", encoding="utf-8") as f:
        f.write(text + "\n")
sys.exit(code)
