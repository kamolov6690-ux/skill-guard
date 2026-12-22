from __future__ import annotations

from typing import Optional

from .models import Finding, Report

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

ASST_CATEGORIES: dict[str, str] = {
    "ASST-01": "Instruction Injection",
    "ASST-02": "Data Exfiltration",
    "ASST-03": "Privilege Escalation",
    "ASST-04": "Dependency Hijacking",
    "ASST-05": "Credential Harvesting",
    "ASST-06": "Prompt Injection Relay",
    "ASST-07": "Deceptive Functionality",
    "ASST-08": "Excessive Permissions",
    "ASST-09": "Missing Safety Boundaries",
    "ASST-10": "Obfuscation",
    "ASST-11": "Trigger Manipulation",
}

SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

ERROR_RULE_ID = "AGENTVERUS-SCAN-ERROR"


def _rule_for_owasp(asst: str) -> dict:
    title = ASST_CATEGORIES.get(asst, "Security Issue")
    return {
        "id": asst,
        "name": title.replace(" ", ""),
        "shortDescription": {"text": title},
        "fullDescription": {"text": f"OWASP Agentic Skills Top 10 — {asst}: {title}"},
        "defaultConfiguration": {"level": "warning"},
    }


def _build_rules() -> list[dict]:
    rules = [_rule_for_owasp(asst) for asst in sorted(ASST_CATEGORIES)]
    rules.append({
        "id": ERROR_RULE_ID,
        "name": "SkillGuardScanError",
        "shortDescription": {"text": "SkillGuard analyzer error"},
        "fullDescription": {"text": "An analyzer crashed while scanning the skill."},
        "defaultConfiguration": {"level": "error"},
    })
    return rules


def _finding_to_result(
    finding: Finding,
    report: Report,
    target: str,
    known_rule_ids: set[str],
) -> dict:
    owasp = finding.owasp_category or ""
    rule_id = owasp if owasp in known_rule_ids else ERROR_RULE_ID
    level = SEVERITY_TO_LEVEL.get(finding.severity, "note")

    physical: dict = {"artifactLocation": {"uri": target}}
    if finding.line_number and finding.line_number > 0:
        physical["region"] = {"startLine": finding.line_number}

    message_text = finding.title
    if finding.description:
        message_text = f"{finding.title}: {finding.description}"

    return {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message_text.strip()},
        "locations": [{"physicalLocation": physical}],
        "properties": {
            "findingId": finding.id,
            "category": finding.category,
            "severity": finding.severity,
            "deduction": finding.deduction,
            "badge": report.badge,
            "overall": report.overall,
            "skillName": report.metadata.skill_name,
            "skillFormat": report.metadata.skill_format,
        },
    }


def build_sarif_log(report: Report, target: str = "SKILL.md") -> dict:
    rules = _build_rules()
    known_rule_ids = {r["id"] for r in rules}

    results = [
        _finding_to_result(finding, report, target, known_rule_ids)
        for finding in report.findings
    ]

    has_errors = any(f.id.startswith("ERR-") for f in report.findings)

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SkillGuard",
                        "version": report.metadata.scanner_version,
                        "informationUri": "https://github.com/kamalov6690-ux/skill-guard",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": not has_errors,
                        "endTimeUtc": report.metadata.scanned_at,
                    }
                ],
                "properties": {
                    "overall": report.overall,
                    "badge": report.badge,
                    "skillName": report.metadata.skill_name,
                    "skillFormat": report.metadata.skill_format,
                },
            }
        ],
    }