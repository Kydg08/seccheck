"""정기 점검 실행기. 로그에는 주소와 취약점 내용을 쓰지 않고 건수만 남긴다."""

import contextlib
import io
import json
import os
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from seccheck import cli
from seccheck.model import SEVERITY_KO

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
    status = "검사 불완전" if report["errors"] else "완료"
    lines.append(f"| {number}번째 | " + " | ".join(str(counts[s]) for s in SEVERITY_KO) + f" | {status} |")
lines += ["", "자세한 내용은 내 컴퓨터에서 `python -m seccheck web 주소`로 확인하세요."]
text = "\n".join(lines)
print(text)
if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(summary, "a", encoding="utf-8") as f:
        f.write(text + "\n")
sys.exit(code)
