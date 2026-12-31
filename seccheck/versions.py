"""생태계별 버전 비교와 취약 범위 판정. 외부 패키지를 쓰지 않는다."""

from __future__ import annotations

import re

from .version_order import composer_key, gem_key, maven_key, nuget_key

_PEP440 = re.compile(
    r"^v?(?:(\d+)!)?(\d+(?:\.\d+)*)"
    r"(?:[-_.]?(alpha|beta|preview|pre|rc|a|b|c)[-_.]?(\d*))?"
    r"(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?"
    r"(?:[-_.]?(dev)[-_.]?(\d*))?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$"
)
_PRE = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}
_SEMVER = re.compile(r"^[v=]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def pep440_key(version: str):
    m = _PEP440.match(version.strip().lower())
    if not m:
        return None
    epoch, release, pre, pre_n, post_n1, post, post_n2, dev, dev_n = m.groups()
    nums = [int(x) for x in release.split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    has_post = post_n1 is not None or post is not None
    if pre:
        pre_key = (0, _PRE.get(pre, pre), int(pre_n or 0))
    elif dev and not has_post:
        pre_key = (-1, "", 0)  # 1.0.dev1 < 1.0a1
    else:
        pre_key = (1, "", 0)
    post_key = int(post_n1 or post_n2 or 0) if has_post else -1
    dev_key = (0, int(dev_n or 0)) if dev else (1, 0)
    return (int(epoch or 0), tuple(nums), pre_key, post_key, dev_key)


def semver_key(version: str):
    m = _SEMVER.match(version.strip())
    if not m:
        return None
    major, minor, patch, pre = m.groups()
    core = (int(major), int(minor or 0), int(patch or 0))
    if pre is None:
        return (core, 1, ())
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (core, 0, ids)


# 새 생태계를 추가하려면 여기에 비교 함수를, deps.py에 파일 해석기를 등록한다.
VERSION_KEYS = {
    "npm": semver_key,
    "PyPI": pep440_key,
    "Packagist": composer_key,
    "Go": semver_key,
    "Maven": maven_key,
    "RubyGems": gem_key,
    "NuGet": nuget_key,
    "crates.io": semver_key,
}


def version_key(ecosystem: str, version: str):
    """비교 가능한 키. 해석할 수 없는 버전이면 None."""
    return VERSION_KEYS[ecosystem](version)


def normalize_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem in ("Packagist", "NuGet") else name


def match_affected(ecosystem: str, version: str, affected: dict) -> tuple[bool, str | None]:
    """OSV affected 항목 하나와 비교해 (영향 여부, 고쳐진 버전)을 돌려준다."""
    listed = version in affected.get("versions", ())
    v = version_key(ecosystem, version)
    if v is None:
        return listed, None

    hit = listed
    fixes = []
    for rng in affected.get("ranges", ()):
        events, from_start = [], False
        for event in rng["events"]:
            for kind, value in event.items():
                # OSV의 introduced "0"은 0.0.0-2018... 같은 시험판까지 포함한 '처음부터'라는 뜻이다.
                if kind == "introduced" and value == "0":
                    from_start = True
                    continue
                key = version_key(ecosystem, value)
                if key is not None:
                    events.append((key, kind, value))
        events.sort(key=lambda e: e[0])

        inside = from_start
        for key, kind, _ in events:
            if kind == "introduced" and v >= key:
                inside = True
            elif kind == "fixed" and v >= key:
                inside = False
            elif kind == "last_affected" and v > key:
                inside = False
        if inside and not _within_last_known(ecosystem, v, rng.get("last_known")):
            inside = False
        hit = hit or inside
        if inside or listed:
            fixes += [(key, value) for key, kind, value in events if kind == "fixed" and key > v][:1]
    for clause in affected.get("constraints", ()):
        if all(_satisfies(ecosystem, v, op, bound) for op, bound in clause):
            hit = True
            fixes += [(version_key(ecosystem, bound), bound) for op, bound in clause if op == "<"]
    if not hit:
        return False, None
    return True, min(fixes)[1] if fixes else None


def _satisfies(ecosystem: str, v, op: str, bound: str) -> bool:
    key = version_key(ecosystem, bound)
    if key is None:
        return False
    return {"<": v < key, "<=": v <= key, ">": v > key, ">=": v >= key, "=": v == key}[op]


def parse_constraints(text: str) -> list[list[tuple[str, str]]]:
    """Composer 범위 표기 '>=1.0,<1.5|2.0.0 - 2.3.1'을 [[(연산자, 버전)]]으로 바꾼다."""
    clauses = []
    for part in re.split(r"\|\|?", text):
        part = re.sub(r"^\s*(\S+)\s+-\s+(\S+)\s*$", r">=\1,<=\2", part)
        clause = []
        for token in re.findall(r"(?:[<>=!]=?|\^|~)?\s*[^\s,]+", part):
            m = re.match(r"^(>=|<=|>|<|==?)?\s*v?(\d[^@]*)(?:@\w+)?$", token.strip())
            if not m:
                clause = []  # 해석할 수 없는 조각이 있으면 그 범위는 쓰지 않는다
                break
            clause.append(((m.group(1) or "=").replace("==", "="), m.group(2)))
        if clause:
            clauses.append(clause)
    return clauses


def _within_last_known(ecosystem: str, v, bound: str | None) -> bool:
    """수정 버전이 없는 GHSA의 '<= 1.2.3' 상한을 적용한다 (Dependabot과 같은 해석)."""
    m = re.match(r"^(<=?)\s*(\S+)$", bound or "")
    key = version_key(ecosystem, m.group(2)) if m else None
    if key is None:
        return True
    return v <= key if m.group(1) == "<=" else v < key
