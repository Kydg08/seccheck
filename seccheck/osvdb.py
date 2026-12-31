"""OSV.dev 공식 덤프를 로컬 SQLite에 저장하고 조회한다.

패키지 목록을 외부 API로 보내지 않는다. 네트워크는 DB를 내려받을 때만 쓴다.
"""

from __future__ import annotations

import datetime as dt
import json
import math
import os
import re
import sqlite3
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from .model import severity_rank
from .versions import VERSION_KEYS, match_affected, normalize_name, parse_constraints, version_key

ECOSYSTEMS = tuple(VERSION_KEYS)
DUMP_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
# OSV에 없는 PHP 권고(FriendsOfPHP 등)를 채운다. 전체 목록을 받으므로 내 패키지 이름은 보내지 않는다.
PACKAGIST_URL = "https://packagist.org/api/security-advisories/?updatedSince=0"
STALE_DAYS = 7


class DatabaseMissing(Exception):
    pass


def default_path() -> Path:
    if custom := os.environ.get("SECCHECK_DB"):
        return Path(custom)
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "seccheck" / "osv.sqlite"


# ---------- 심각도 ----------

_GHSA_LEVEL = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}
_CVSS3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0},
    "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}


def cvss3_score(vector: str) -> float | None:
    """CVSS 3.x 기본 점수. 다른 버전이거나 형식이 틀리면 None."""
    if not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(part.split(":") for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        w = {k: table[m[k]] for k, table in _CVSS3.items()}
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploit = 8.22 * w["AV"] * w["AC"] * pr * w["UI"]
    total = min((1.08 if changed else 1) * (impact + exploit), 10)
    # 규격의 roundup: 부동소수 오차를 피하려고 정수로 계산한다.
    n = round(total * 100000)
    return n / 100000 if n % 10000 == 0 else (math.floor(n / 10000) + 1) / 10


def _severity(record: dict) -> str:
    if record["id"].startswith("MAL-"):
        return "critical"
    level = (record.get("database_specific") or {}).get("severity")
    if isinstance(level, str) and level.upper() in _GHSA_LEVEL:
        return _GHSA_LEVEL[level.upper()]
    scores = [cvss3_score(s.get("score", "")) for s in record.get("severity") or ()]
    scores = [s for s in scores if s is not None]
    if not scores:
        return "unknown"
    top = max(scores)
    return "critical" if top >= 9 else "high" if top >= 7 else "medium" if top >= 4 else "low"


# ---------- 내려받기와 저장 ----------


def _compact(record: dict, ecosystem: str) -> dict[str, dict]:
    """레코드 하나를 {패키지명: 저장할 내용}으로 줄인다."""
    summary = record.get("summary") or (record.get("details") or "").strip().split("\n")[0]
    base = {
        "id": record["id"],
        "aliases": record.get("aliases") or [],
        "summary": summary[:300],
        "severity": _severity(record),
    }
    result: dict[str, dict] = {}
    for aff in record.get("affected") or ():
        pkg = aff.get("package") or {}
        # "Packagist:https://packages.drupal.org/8"처럼 저장소 주소가 붙기도 한다.
        if (pkg.get("ecosystem") or "").split(":")[0] != ecosystem:
            continue
        last_known = (aff.get("database_specific") or {}).get("last_known_affected_version_range")
        ranges = [
            {"events": r.get("events") or [], "last_known": last_known}
            for r in aff.get("ranges") or ()
            if r.get("type") != "GIT"
        ]
        entry = result.setdefault(normalize_name(ecosystem, pkg["name"]), {**base, "affected": []})
        entry["affected"].append({"ranges": ranges, "versions": aff.get("versions") or []})
    return result


def _packagist_entries(data: dict):
    """Packagist 권고 목록을 (패키지명, 저장할 내용)으로 바꾼다."""
    for advisories in data["advisories"].values():
        for a in advisories if isinstance(advisories, list) else advisories.values():
            remote = [s.get("remoteId") or "" for s in a.get("sources") or ()]
            aliases = [i for i in (a.get("cve"), *remote) if i and re.match(r"(CVE|GHSA)-", i)]
            entry = {
                "id": a["advisoryId"],
                "aliases": aliases,
                "summary": (a.get("title") or "")[:300],
                "severity": _GHSA_LEVEL.get((a.get("severity") or "").upper(), "unknown"),
                "affected": [{"constraints": parse_constraints(a.get("affectedVersions") or "")}],
            }
            yield normalize_name("Packagist", a["packageName"]), entry


def import_zip(db_path: Path, ecosystem: str, zip_path: Path, extra=()) -> int:
    """덤프를 한 트랜잭션으로 교체한다. 중간에 실패하면 이전 DB가 그대로 남는다."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path)
    count = 0
    try:
        with con, zipfile.ZipFile(zip_path) as archive:
            con.execute("CREATE TABLE IF NOT EXISTS meta (eco TEXT PRIMARY KEY, updated TEXT, count INTEGER)")
            con.execute("CREATE TABLE IF NOT EXISTS vuln (eco TEXT, name TEXT, data TEXT)")
            con.execute("CREATE INDEX IF NOT EXISTS vuln_name ON vuln (eco, name)")
            con.execute("DELETE FROM vuln WHERE eco = ?", (ecosystem,))
            for member in archive.namelist():
                if not member.endswith(".json"):
                    continue
                record = json.loads(archive.read(member))
                if record.get("withdrawn"):
                    continue
                count += 1
                con.executemany(
                    "INSERT INTO vuln VALUES (?, ?, ?)",
                    [
                        (ecosystem, name, json.dumps(data, ensure_ascii=False))
                        for name, data in _compact(record, ecosystem).items()
                    ],
                )
            if count == 0:
                raise ValueError(f"{ecosystem} 덤프에 취약점 레코드가 없습니다")
            con.executemany(
                "INSERT INTO vuln VALUES (?, ?, ?)",
                [(ecosystem, name, json.dumps(data, ensure_ascii=False)) for name, data in extra],
            )
            now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
            con.execute("INSERT OR REPLACE INTO meta VALUES (?, ?, ?)", (ecosystem, now, count))
    finally:
        con.close()
    return count


def _download(url: str, path: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "seccheck"})
    with urllib.request.urlopen(request, timeout=60) as response, open(path, "wb") as out:
        while chunk := response.read(1 << 20):
            out.write(chunk)


def update(db_path: Path, ecosystems, log=print) -> None:
    for eco in ecosystems:
        log(f"[{eco}] 취약점 DB 내려받는 중...")
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "all.zip"
            _download(DUMP_URL.format(eco=eco), zip_path)
            extra = []
            if eco == "Packagist":
                _download(PACKAGIST_URL, Path(tmp) / "packagist.json")
                extra = list(_packagist_entries(json.loads((Path(tmp) / "packagist.json").read_bytes())))
            log(f"[{eco}] 색인 만드는 중...")
            log(f"[{eco}] 완료: {import_zip(db_path, eco, zip_path, extra):,}건")


# ---------- 조회 ----------


class Database:
    def __init__(self, path: Path):
        if not path.is_file():
            raise DatabaseMissing("취약점 DB가 없습니다. 먼저 'seccheck update-db'를 실행하세요.")
        # 조회 중에는 DB도 읽기 전용으로 연다.
        self.con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        self.meta = {eco: (updated, n) for eco, updated, n in self.con.execute("SELECT * FROM meta")}

    def close(self) -> None:
        self.con.close()

    def age_days(self, ecosystem: str) -> int:
        updated = dt.datetime.fromisoformat(self.meta[ecosystem][0])
        return (dt.datetime.now(dt.timezone.utc) - updated).days

    def lookup(self, ecosystem: str, name: str, version: str) -> list[dict]:
        """영향받는 취약점 목록. 같은 취약점(CVE/GHSA/PYSEC)은 하나로 합친다."""
        if ecosystem not in self.meta:
            raise DatabaseMissing(f"{ecosystem} 취약점 DB가 없습니다. 'seccheck update-db'를 실행하세요.")
        rows = self.con.execute(
            "SELECT data FROM vuln WHERE eco = ? AND name = ?", (ecosystem, normalize_name(ecosystem, name))
        )
        hits = []
        for (data,) in rows:
            vuln = json.loads(data)
            results = [match_affected(ecosystem, version, a) for a in vuln["affected"]]
            if any(hit for hit, _ in results):
                fixes = [fix for hit, fix in results if hit and fix]
                hits.append(
                    {
                        "ids": {vuln["id"], *vuln["aliases"]},
                        "summary": vuln["summary"],
                        "severity": vuln["severity"],
                        "fixed": _latest(ecosystem, fixes),
                    }
                )
        return [_describe(ecosystem, group) for group in _merge(hits)]

    def safe_version(self, ecosystem: str, name: str, vulns: list[dict]) -> tuple[str | None, list[dict]]:
        """모든 수정이 들어간 버전과, 그 버전에도 남는 취약점.

        수정 버전 자체에 다른 취약점이 있을 수 있어 깨끗해질 때까지 다시 대조한다.
        """
        target, remaining = None, vulns
        while fix := _latest(ecosystem, [v["fixed"] for v in remaining if v["fixed"]]):
            target = fix
            remaining = self.lookup(ecosystem, name, target)
        return target, remaining


def _latest(ecosystem: str, versions: list[str]) -> str | None:
    return max(versions, key=lambda v: version_key(ecosystem, v), default=None)


def _merge(hits: list[dict]) -> list[list[dict]]:
    groups: list[tuple[set, list]] = []
    for hit in hits:
        ids, members = set(hit["ids"]), [hit]
        rest = []
        for group in groups:
            if group[0] & ids:
                ids |= group[0]
                members = group[1] + members
            else:
                rest.append(group)
        groups = [*rest, (ids, members)]
    return [members for _, members in groups]


def _describe(ecosystem: str, group: list[dict]) -> dict:
    ids = set().union(*(h["ids"] for h in group))

    def first(pattern: str):
        return next((i for i in sorted(ids) if re.match(pattern, i)), None)

    # GHSA 레코드의 요약이 가장 잘 정리되어 있어 우선한다.
    group = sorted(group, key=lambda h: not any(i.startswith("GHSA-") for i in h["ids"]))
    link_id = first("GHSA-") or first("MAL-") or first("PYSEC-|GO-|RUSTSEC-|DRUPAL-") or first("PKSA-") or sorted(ids)[0]
    site = "https://packagist.org/security-advisories/" if link_id.startswith("PKSA-") else "https://osv.dev/vulnerability/"
    return {
        "id": first("MAL-") or first("CVE-") or link_id,
        "severity": min((h["severity"] for h in group), key=severity_rank),
        "summary": next((h["summary"] for h in group if h["summary"]), ""),
        "fixed": _latest(ecosystem, [h["fixed"] for h in group if h["fixed"]]),
        "url": site + link_id,
    }
