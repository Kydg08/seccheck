"""규칙이 복잡한 생태계의 버전 비교 (Maven, RubyGems, Composer, NuGet)."""

from __future__ import annotations

import re
from functools import cmp_to_key

# ---------- Composer (PHP) ----------

_COMPOSER = re.compile(
    r"^v?(\d+(?:\.\d+){0,3})(?:[._-]?(stable|alpha|beta|rc|patch|pl|a|b|p)[.-]?(\d*)(?:[.-]\d+)*)?(?:[._-]?(dev)\d*)?(?:\+.*)?$"
)
_STABILITY = {"alpha": -3, "a": -3, "beta": -2, "b": -2, "rc": -1, "stable": 0, "patch": 1, "pl": 1, "p": 1}


def composer_key(version: str):
    m = _COMPOSER.match(re.sub(r"^\d+\.x-", "", version.strip().lower()))  # 드루팔 8.x-1.2
    if not m:
        return None
    nums, stability, number, dev = m.groups()
    parts = [int(x) for x in nums.split(".")]
    level = _STABILITY[stability] if stability else (-4 if dev else 0)
    return (tuple(parts + [0] * (4 - len(parts))), level, int(number or 0), 0 if dev else 1)


# ---------- NuGet (.NET) ----------

_NUGET = re.compile(r"^v?(\d+(?:\.\d+){0,3})(?:-([0-9a-z.-]+))?(?:\+.*)?$")


def nuget_key(version: str):
    m = _NUGET.match(version.strip().lower())
    if not m:
        return None
    parts = [int(x) for x in m.group(1).split(".")]
    pre = m.group(2)
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return (tuple(parts + [0] * (4 - len(parts))), 0 if pre else 1, ids)


# ---------- RubyGems ----------


def _gem_segments(version: str) -> list:
    raw = [int(s) if s.isdigit() else s for s in re.findall(r"[0-9]+|[a-z]+", version.replace("-", ".pre."), re.I)]
    split = next((i for i, s in enumerate(raw) if isinstance(s, str)), len(raw))
    out = []
    for part in (raw[:split], raw[split:]):
        while part and part[-1] == 0:
            part.pop()
        out += part
    return out


def _gem_cmp(a: list, b: list) -> int:
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else 0
        y = b[i] if i < len(b) else 0
        if x == y:
            continue
        if isinstance(x, str) != isinstance(y, str):
            return -1 if isinstance(x, str) else 1
        return -1 if x < y else 1
    return 0


_gem_key = cmp_to_key(_gem_cmp)


def gem_key(version: str):
    version = version.strip()
    if not re.match(r"^\d+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$", version):
        return None
    return _gem_key(_gem_segments(version))


# ---------- Maven (Java) ----------
# maven-artifact의 ComparableVersion과 같은 규칙. 값은 int, 한정자는 str, 하이픈 묶음은 list.

_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}


def _maven_parse(version: str) -> list:
    root: list = []
    stack, current = [root], root

    def nest():
        nonlocal current
        child: list = []
        current.append(child)
        current = child
        stack.append(child)

    def qualifier(text: str, before_digit: bool) -> str:
        if before_digit:
            text = {"a": "alpha", "b": "beta", "m": "milestone"}.get(text, text)
        return _ALIASES.get(text, text)

    groups = version.lower().split("-")
    for group_index, group in enumerate(groups):
        if group_index:
            nest()
        tokens = group.split(".")
        for token_index, token in enumerate(tokens):
            last_token = group_index == len(groups) - 1 and token_index == len(tokens) - 1
            pieces = re.findall(r"[0-9]+|[^0-9]+", token) or ["0"]
            for i, piece in enumerate(pieces):
                if piece.isdigit():
                    if i:
                        nest()
                    current.append(int(piece))
                else:
                    before_digit = i + 1 < len(pieces)
                    if current and (i or before_digit or last_token):  # 1.0.X1은 1.0-X1과 같다
                        nest()
                    current.append(qualifier(piece, before_digit))
    for items in reversed(stack):
        for i in range(len(items) - 1, -1, -1):
            if items[i] in (0, "", []):
                del items[i]
            elif not isinstance(items[i], list):
                break
    return root


def _maven_qualifier(q: str) -> tuple:
    return (_QUALIFIERS.index(q), "") if q in _QUALIFIERS else (len(_QUALIFIERS), q)


def _maven_cmp(a, b) -> int:
    if a is None:
        return 0 if b is None else -_maven_cmp(b, None)
    if b is None:
        if isinstance(a, int):
            return 1 if a else 0
        if isinstance(a, str):
            x, y = _maven_qualifier(a), _maven_qualifier("")
            return (x > y) - (x < y)
        return next((r for r in (_maven_cmp(item, None) for item in a) if r), 0)
    if isinstance(a, list) and isinstance(b, list):
        for i in range(max(len(a), len(b))):
            r = _maven_cmp(a[i] if i < len(a) else None, b[i] if i < len(b) else None)
            if r:
                return r
        return 0
    if type(a) is type(b):
        x, y = (_maven_qualifier(a), _maven_qualifier(b)) if isinstance(a, str) else (a, b)
        return (x > y) - (x < y)
    rank = {str: 0, list: 1, int: 2}
    return 1 if rank[type(a)] > rank[type(b)] else -1


_maven_key = cmp_to_key(_maven_cmp)


def maven_key(version: str):
    version = version.strip()
    if not re.match(r"^[0-9A-Za-z][\w.+-]*$", version):
        return None
    return _maven_key(_maven_parse(version))
