from __future__ import annotations

from typing import Iterable

from .models import CategoryResult, Finding, Metadata, Report

SCANNER_VERSION = "0.8.1"

CATEGORY_WEIGHTS: dict[str, float] = {
    "permissions": 0.20,
    "injection": 0.25,
    "dependencies": 0.15,
    "behavioral": 0.15,
    "content": 0.10,
    "code-safety": 0.15,
}

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

SEVERITY_DEMOTE = {
    "critical": "high",
    "high": "medium",
    "medium": "low",
    "low": "info",
    "info": "info",
}

CONTENT_BONUSES = {
    "CONT-SAFETY-GOOD": 10,
    "CONT-OUTPUT-GOOD": 5,
    "CONT-ERROR-GOOD": 5,
}


def clamp(value: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, value))


def downgrade_severity(severity: str) -> str:
    return SEVERITY_DEMOTE.get(severity, "info")


def content_base(findings: Iterable[Finding]) -> int:
    """Content starts at 80 and gets bonuses for good practices (cap 100)."""
    base = 80
    for finding in findings:
        base += CONTENT_BONUSES.get(finding.id, 0)
    return int(min(base, 100))


def recompute_category_score(category: str, findings: Iterable[Finding]) -> int:
    findings_list = list(findings)
    base = content_base(findings_list) if category == "content" else 100
    total_deduction = sum(f.deduction for f in findings_list)
    return int(clamp(base - total_deduction, 0, 100))


def make_category_result(
    category: str,
    findings: list[Finding],
    summary: str = "",
) -> CategoryResult:
    return CategoryResult(
        score=recompute_category_score(category, findings),
        weight=CATEGORY_WEIGHTS.get(category, 0.0),
        findings=findings,
        summary=summary,
    )


def compute_badge(overall: int, findings: list[Finding]) -> str:
    """Badge order is strict per spec §6."""
    critical_count = sum(1 for f in findings if f.severity == "critical")
    high_count = sum(1 for f in findings if f.severity == "high")

    if critical_count > 0:
        return "rejected"
    if overall < 50:
        return "rejected"
    if overall < 75:
        return "suspicious"
    if any(
        f.id.startswith("BEH-CONFIG-TAMPER-")
        or f.id.startswith("CS-CONFIG-TAMPER-")
        for f in findings
    ):
        return "suspicious"
    if overall < 90 and high_count <= 2:
        return "conditional"
    if overall >= 90 and high_count == 0:
        return "certified"
    if high_count > 2:
        return "suspicious"
    if high_count > 0:
        return "conditional"
    return "certified"


def aggregate_scores(categories: dict[str, CategoryResult]) -> tuple[int, str]:
    all_findings = [f for cat in categories.values() for f in cat.findings]
    has_global_criticals = any(f.severity == "critical" for f in all_findings)

    weighted = 0.0
    raw_scores: list[int] = []

    for name, category_result in categories.items():
        findings = category_result.findings
        raw = recompute_category_score(name, findings)
        raw_scores.append(raw)

        cat_criticals = any(f.severity == "critical" for f in findings)
        effective = (
            max(raw, 30)
            if (not has_global_criticals and not cat_criticals)
            else raw
        )
        weighted += effective * CATEGORY_WEIGHTS.get(name, 0.0)

    critical_count = sum(1 for f in all_findings if f.severity == "critical")
    threat_high_count = sum(
        1
        for f in all_findings
        if f.severity == "high"
        and (f.category == "injection" or "Concealment" in f.title)
    )
    severity_penalty = min(critical_count * 8 + threat_high_count * 3, 50)

    min_category = min(raw_scores) if raw_scores else 100
    drag = (
        round((60 - min_category) / 2)
        if critical_count > 0 and min_category < 60
        else 0
    )

    overall = int(round(clamp(weighted - severity_penalty - drag, 0, 100)))
    badge = compute_badge(overall, all_findings)
    return overall, badge


def build_report(
    categories: dict[str, CategoryResult],
    metadata: Metadata | None = None,
) -> Report:
    overall, badge = aggregate_scores(categories)
    all_findings = [f for cat in categories.values() for f in cat.findings]
    return Report(
        overall=overall,
        badge=badge,
        categories=categories,
        findings=all_findings,
        metadata=metadata or Metadata(scanner_version=SCANNER_VERSION),
    )