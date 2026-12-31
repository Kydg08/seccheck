"""Git이 추적하는 파일 목록 읽기.

git 명령은 대상 저장소의 설정(fsmonitor 등)에 적힌 프로그램을 실행할 수 있어 쓰지 않고,
.git/index 파일을 직접 해석한다. 형식: https://git-scm.com/docs/index-format
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path


def tracked_files(git_dir: Path) -> set[str] | None:
    """저장소 기준 경로 목록. 확인할 수 없으면 None."""
    index = git_dir / "index"
    if git_dir.is_symlink() or not git_dir.is_dir() or index.is_symlink():
        return None
    if not index.exists():
        return set() if (git_dir / "HEAD").is_file() else None  # 아직 아무것도 추가하지 않은 저장소
    try:
        return _parse(index.read_bytes())
    except (OSError, ValueError, IndexError, struct.error):
        return None


def _parse(data: bytes) -> set[str] | None:
    signature, version, count = struct.unpack(">4sII", data[:12])
    if signature != b"DIRC" or version not in (2, 3, 4):
        return None
    size = 32 if hashlib.sha256(data[:-32]).digest() == data[-32:] else 20
    paths, previous, pos = set(), b"", 12
    for _ in range(count):
        start = pos
        flags = struct.unpack(">H", data[pos + 40 + size : pos + 42 + size])[0]
        pos += 42 + size + (2 if version >= 3 and flags & 0x4000 else 0)
        if version == 4:  # 앞 경로와 겹치는 부분을 생략한 형식
            strip = data[pos] & 0x7F
            while data[pos] & 0x80:
                pos += 1
                strip = ((strip + 1) << 7) | (data[pos] & 0x7F)
            pos += 1
            end = data.index(b"\0", pos)
            path = previous[: len(previous) - strip] + data[pos:end]
            pos = end + 1
        else:
            end = data.index(b"\0", pos)
            path = data[pos:end]
            pos = start + ((end - start) // 8 + 1) * 8
        previous = path
        paths.add(path.decode("utf-8", "surrogateescape"))
    # 분할 인덱스는 나머지 목록이 다른 파일에 있어 이것만으로는 알 수 없다.
    return None if data[pos : pos + 4] == b"link" else paths
