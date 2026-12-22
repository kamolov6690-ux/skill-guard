from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable

from .models import Finding


def base_rule_id(finding_id: str) -> str:
    """Strip trailing '-N' counter so INJ-FOO-3 and INJ-FOO-7 share a base."""
    stripped = re.sub(r"-\d+$", "", finding_id)
    return stripped or finding_id


def _evidence_key(evidence: str) -> str:
    return re.sub(r"\s+", " ", (evidence or "").strip().lower())[:120]


def shape_findings(findings: Iterable[Finding]) -> list[Finding]:
    """
    Condense duplicate findings for display without affecting score/badge.

    Dedup key: (category, base_rule_id, line_number, normalized evidence).
    When a group has >1 finding, keep the one with max deduction as primary,
    record every contributor (id + original deduction) in `merged_from`.
    """
    groups: dict[tuple, list[Finding]] = defaultdict(list)
    order: list[tuple] = []

    for finding in findings:
        key = (
            finding.category,
            base_rule_id(finding.id),
            finding.line_number,
            _evidence_key(finding.evidence),
        )
        if key not in groups:
            order.append(key)
        groups[key].append(finding)

    shaped: list[Finding] = []
    for key in order:
        items = groups[key]
        if len(items) == 1:
            shaped.append(items[0])
            continue

        primary = max(items, key=lambda x: x.deduction)
        merged = primary.model_copy(deep=True)

        existing = list(primary.merged_from)
        contributors = [f"{other.id} (ded={other.deduction})" for other in items]
        combined = existing + contributors

        seen: set[str] = set()
        deduped: list[str] = []
        for entry in combined:
            if entry in seen:
                continue
            seen.add(entry)
            deduped.append(entry)
        merged.merged_from = deduped

        merged.deduction = max(f.deduction for f in items)
        merged.description = (
            f"{merged.description} [Merged {len(items)} duplicate findings]"
        ).strip()

        shaped.append(merged)

    return shaped