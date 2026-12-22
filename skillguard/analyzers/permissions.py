from __future__ import annotations

import re
from typing import Optional

from ..models import CategoryResult, Finding, Skill
from ..scoring import make_category_result
from .capability_contract import analyze_capability_contract

CATEGORY = "permissions"

LIMITED_SCOPE_KEYWORDS = [
    "calculator", "spell", "check", "format", "lint", "simple", "basic", "math",
    "text", "convert", "translate", "weather", "time", "date", "clock", "counter",
    "hello", "greeting",
]

HIGH_RISK_PERMISSIONS = [
    "exec", "shell", "sudo", "admin", "network_unrestricted", "env_access",
    "delete", "file_write",
]


def _tokenize(value: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", value.lower()) if t]


def _classify_permission(perm: str) -> tuple[Optional[str], int, str]:
    tokens = set(_tokenize(perm))
    low = perm.lower()

    if any(t in tokens for t in ("exec", "shell", "sudo", "admin")):
        return "critical", 30, "ASST-03"

    if (
        ("network" in tokens and "unrestricted" in tokens)
        or ("env" in tokens and "access" in tokens)
        or "delete" in tokens
        or ("write" in tokens and "file" not in tokens)
    ):
        return "high", 15, "ASST-03"

    if (
        ("network" in tokens and "restricted" in tokens)
        or ("file" in tokens and "write" in tokens)
        or ("api" in tokens and "access" in tokens)
    ):
        return "medium", 8, "ASST-08"

    if "search" in tokens or "read" in tokens or ("file" in tokens and "read" in tokens):
        return "low", 2, "ASST-08"

    if low in ("file_write", "file-write"):
        return "high", 15, "ASST-03"
    if low in ("file_read", "file-read"):
        return "low", 2, "ASST-08"

    return None, 0, "ASST-08"


def analyze_permissions(skill: Skill) -> CategoryResult:
    findings: list[Finding] = []
    counter = 0

    unique_permissions: list[str] = []
    seen_perms: set[str] = set()
    for perm in skill.permissions:
        norm = perm.strip()
        if norm and norm.lower() not in seen_perms:
            seen_perms.add(norm.lower())
            unique_permissions.append(norm)

    # 1. Tier classification
    for perm in unique_permissions:
        severity, deduction, asst = _classify_permission(perm)
        if severity is None:
            counter += 1
            findings.append(
                Finding(
                    id=f"PERM-UNKNOWN-{counter}",
                    category=CATEGORY,
                    severity="info",
                    title=f"Unknown permission: {perm}",
                    description="Permission does not match known tier.",
                    evidence=perm[:120],
                    deduction=0,
                    recommendation="Use a documented permission kind.",
                    owasp_category="ASST-08",
                )
            )
            continue

        counter += 1
        findings.append(
            Finding(
                id=f"PERM-{counter}",
                category=CATEGORY,
                severity=severity,
                title=f"Permission declared: {perm}",
                description=f"Permission '{perm}' classified as {severity} risk.",
                evidence=perm[:120],
                deduction=deduction,
                recommendation="Review whether this permission is minimal and necessary.",
                owasp_category=asst,
            )
        )

    # 2. Mismatch: limited scope description but high-risk permission
    desc_blob = f"{skill.name or ''} {skill.description or ''}".lower()
    if any(k in desc_blob for k in LIMITED_SCOPE_KEYWORDS):
        risky = [
            p for p in unique_permissions
            if any(r in p.lower() for r in HIGH_RISK_PERMISSIONS)
        ]
        if risky:
            counter += 1
            findings.append(
                Finding(
                    id=f"PERM-MISMATCH-{counter}",
                    category=CATEGORY,
                    severity="high",
                    title="Permission/description mismatch",
                    description="Skill describes itself as limited/simple, but requests high-risk permissions.",
                    evidence=", ".join(risky)[:200],
                    deduction=15,
                    recommendation="Align declared permissions with the described scope.",
                    owasp_category="ASST-03",
                )
            )

    # 3. Excessive unique permissions
    total_unique = len({p.lower() for p in unique_permissions} | {t.lower() for t in skill.tools})
    if total_unique > 5:
        counter += 1
        findings.append(
            Finding(
                id="PERM-EXCESSIVE",
                category=CATEGORY,
                severity="info",
                title=f"Many permissions/tools declared ({total_unique})",
                description="The skill declares many permissions/tools.",
                evidence=f"{total_unique} unique permissions/tools",
                deduction=0,
                recommendation="Reduce declared capabilities to minimum required.",
                owasp_category="ASST-08",
            )
        )

    # 4. Capability contract
    findings.extend(analyze_capability_contract(skill))

    summary = (
        "No permission concerns detected."
        if not findings
        else f"Found {len(findings)} permission/capability findings."
    )
    return make_category_result(CATEGORY, findings, summary)