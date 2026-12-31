"""검사 결과를 담는 공통 자료형."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ["critical", "high", "medium", "low", "unknown"]
SEVERITY_KO = {
    "critical": "심각",
    "high": "높음",
    "medium": "보통",
    "low": "낮음",
    "unknown": "미분류",
}


def severity_rank(severity: str) -> int:
    """값이 작을수록 위험하다."""
    return SEVERITIES.index(severity)


@dataclass
class Finding:
    category: str  # dependency | code | secret | web
    rule: str
    severity: str
    title: str
    location: str
    detail: str = ""
    fix: str = ""
    cwe: str = ""
    # True: 공개 취약점 DB나 실제 응답으로 확인됨 / False: 패턴 기반 의심, 사람이 확인해야 함
    confirmed: bool = False
    refs: list[dict] = field(default_factory=list)


@dataclass
class Report:
    target: str
    findings: list[Finding] = field(default_factory=list)
    checked: list[str] = field(default_factory=list)  # 실제로 검사한 것
    notices: list[str] = field(default_factory=list)  # 검사하지 못했거나 알아둘 것
    errors: list[str] = field(default_factory=list)  # 검사가 불완전해진 원인

    def sort(self) -> None:
        self.findings.sort(
            key=lambda f: (severity_rank(f.severity), not f.confirmed, f.category, f.location)
        )
