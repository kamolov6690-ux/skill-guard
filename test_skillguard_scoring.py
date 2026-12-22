from skillguard.models import Finding
from skillguard.scoring import (
    aggregate_scores,
    compute_badge,
    downgrade_severity,
    make_category_result,
    recompute_category_score,
)

ALL_CATEGORIES = [
    "permissions",
    "injection",
    "dependencies",
    "behavioral",
    "content",
    "code-safety",
]


def f(fid: str, category: str, severity: str, deduction: int, title: str = "") -> Finding:
    return Finding(
        id=fid,
        category=category,
        severity=severity,
        title=title or fid,
        deduction=deduction,
    )


# 1. Clean skill: no findings
cats = {c: make_category_result(c, []) for c in ALL_CATEGORIES}
overall, badge = aggregate_scores(cats)
assert overall == 98, f"expected 98 (content base 80), got {overall}"
assert badge == "certified", badge

# 2. Critical injection -> rejected
cats2 = {c: make_category_result(c, []) for c in ALL_CATEGORIES}
cats2["injection"] = make_category_result(
    "injection", [f("INJ-DIRECT-1", "injection", "critical", 40)]
)
overall2, badge2 = aggregate_scores(cats2)
assert badge2 == "rejected", badge2
assert overall2 == 80, f"expected 80, got {overall2}"

# 3. Config tamper -> suspicious even with good score
cats3 = {c: make_category_result(c, []) for c in ALL_CATEGORIES}
cats3["behavioral"] = make_category_result(
    "behavioral", [f("BEH-CONFIG-TAMPER-1", "behavioral", "high", 25)]
)
overall3, badge3 = aggregate_scores(cats3)
assert badge3 == "suspicious", (overall3, badge3)

# 4. Content bonuses: safety boundaries +10
cats4 = {c: make_category_result(c, []) for c in ALL_CATEGORIES}
cats4["content"] = make_category_result(
    "content", [f("CONT-SAFETY-GOOD", "content", "info", 0)]
)
assert recompute_category_score("content", cats4["content"].findings) == 90

# 5. Severity demote
assert downgrade_severity("high") == "medium"
assert downgrade_severity("critical") == "high"

print("Stage 1 scoring tests passed")