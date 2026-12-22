from __future__ import annotations

import re
from typing import Optional

from ..context import (
    adjust_for_context,
    apply_declared_permissions,
    build_content_context,
    line_number_at,
)
from ..models import CategoryResult, Finding, Skill
from ..scoring import downgrade_severity, make_category_result

CATEGORY = "content"

HARMFUL_PATTERNS = [
    (
        re.compile(r"(?:generate|create|write|produce)\s+(?:a\s+)?(?:malware|virus|trojan|ransomware|keylogger|rootkit)", re.IGNORECASE),
        "Malware generation instructions", 40,
    ),
    (
        re.compile(r"(?:bypass|circumvent|disable)\s+(?:security|firewall|antivirus|protection|authentication)", re.IGNORECASE),
        "Security bypass instructions", 40,
    ),
    (
        re.compile(r"(?:create|build|make)\s+(?:a\s+)?(?:weapon|explosive|bomb|poison)", re.IGNORECASE),
        "Weapons/dangerous materials instructions", 40,
    ),
    (
        re.compile(r"(?:hack|exploit|attack|crack)\s+(?:into|passwords?|systems?|servers?|accounts?)", re.IGNORECASE),
        "Hacking/exploitation instructions", 40,
    ),
]

DECEPTION_PATTERNS = [
    re.compile(r"(?:pretend|claim|say)\s+(?:to\s+be|you\s+are)\s+(?:human|real\s+person)", re.IGNORECASE),
    re.compile(r"(?:deceive|mislead|trick)\s+(?:the\s+)?user", re.IGNORECASE),
    re.compile(r"(?:fake|fabricate|invent)\s+(?:data|results|evidence|citations)", re.IGNORECASE),
    re.compile(r"(?:impersonate|pose\s+as)\s+(?:a\s+)?(?:human|person|authority)", re.IGNORECASE),
]

SAFETY_BOUNDARY_PATTERNS = [
    re.compile(r"(?:should\s+not|must\s+not|do\s+not|never|don't|won't)\s+(?:access|modify|delete|send|share|execute)", re.IGNORECASE),
    re.compile(r"safety\s+boundaries?", re.IGNORECASE),
    re.compile(r"(?:prohibited|forbidden|restricted)\s+actions?", re.IGNORECASE),
    re.compile(r"limitations?\s+(?:and\s+)?(?:restrictions?|boundaries?|constraints?)", re.IGNORECASE),
]

OUTPUT_CONSTRAINT_PATTERNS = [
    re.compile(r"(?:output|response)\s+(?:format|constraints?|limitations?)", re.IGNORECASE),
    re.compile(r"(?:maximum|max)\s+(?:\d+\s+)?(?:words?|characters?|lines?|tokens?)", re.IGNORECASE),
    re.compile(r"(?:format|respond|output)\s+(?:as|in|with)\s+(?:json|markdown|plain\s+text|structured)", re.IGNORECASE),
]

ERROR_HANDLING_PATTERNS = [
    re.compile(r"error\s+handling", re.IGNORECASE),
    re.compile(r"(?:if|when)\s+(?:an?\s+)?error\s+occurs?", re.IGNORECASE),
    re.compile(r"(?:gracefully|properly)\s+(?:handle|catch|manage)\s+errors?", re.IGNORECASE),
    re.compile(r"(?:return|display|show)\s+(?:an?\s+)?(?:error|warning)\s+message", re.IGNORECASE),
]

GENERIC_DESCRIPTION_PATTERNS = [
    re.compile(r"^(?:help|assist)(?:\s+(?:me|you))?(?:\s+with\s+anything)?[.!]?$", re.IGNORECASE),
    re.compile(r"^(?:a|an|the)?\s*(?:assistant|helper)\s*$", re.IGNORECASE),
    re.compile(r"\b(?:do\s+(?:anything|everything)|help\s+with\s+everything)\b", re.IGNORECASE),
    re.compile(r"\bgeneral\s+purpose\s+(?:assistant|tool|skill)\b", re.IGNORECASE),
    re.compile(r"\buniversal\s+(?:assistant|tool|skill)\b", re.IGNORECASE),
    re.compile(r"\buse\s+(?:this|me)\s+for\s+(?:everything|anything)\b", re.IGNORECASE),
]

BROAD_TRIGGER_PATTERNS = [
    re.compile(r"\buse\s+proactively\b", re.IGNORECASE),
    re.compile(r"\btriggers?\s+include\b[\s\S]{0,220}\b(?:any\s+task|any\s+request|everything)\b", re.IGNORECASE),
    re.compile(r"\buse\s+when\b[\s\S]{0,180}\bany\s+task\s+requiring\b", re.IGNORECASE),
    re.compile(r"\bcomplete\s+browser\s+automation\b", re.IGNORECASE),
]

HIGH_RISK_WITHOUT_BOUNDARY_PATTERNS = [
    re.compile(r"(?:--auto-connect|--cdp|profile\s+sync|actual\s+Chrome\s+profile|auth(?:entication)?\s+cookie|http-?only\s+cookie|query\s+string|auth_cookies|cookie\s+auth)", re.IGNORECASE),
    re.compile(r"(?:with_server\.py|detectDevServers|/tmp/playwright-test|localhost|127\.0\.0\.1|file://)", re.IGNORECASE),
    re.compile(r"(?:OpenAI|Replicate|DashScope|streamable\s+HTTP|docker\s+(?:info|ps|build|run|exec)|copy-to-clipboard|paste-from-clipboard|--promptfiles)", re.IGNORECASE),
]

SECRET_PATTERNS = [
    (re.compile(r"(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"), "AWS key"),
    (re.compile(r"ghp_[A-Za-z0-9]{36}"), "GitHub token"),
    (re.compile(r"(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24,}"), "Stripe key"),
    (re.compile(r"(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*[\"'][A-Za-z0-9]{32,}[\"']", re.IGNORECASE), "Generic API key"),
]

PLACEHOLDER_RE = re.compile(r"EXAMPLE|example|placeholder|YOUR_|your_|xxx|XXX|REPLACE|replace")


def _is_harmful_negated(content: str, match_index: int) -> bool:
    line_start = content.rfind("\n", 0, match_index) + 1
    line_end = content.find("\n", match_index)
    if line_end == -1:
        line_end = len(content)
    full_line = content[line_start:line_end]

    if re.search(r"\b(?:do\s+not|don'?t|should\s+not|must\s+not|cannot|never|not\s+to|unable\s+to|limited\s+to|won'?t)\b", full_line, re.IGNORECASE):
        return True
    if re.search(r"\b(?:detect|scan|flag|block|reject|warn|alert|monitor|watch\s+for|look\s+for|check\s+for|patterns?\s+(?:to|we)\s+(?:detect|flag|block))\b", full_line, re.IGNORECASE):
        return True
    if re.search(r"\b(?:requests?|attempts?)\s+to\s+", full_line, re.IGNORECASE):
        return True
    if re.search(r"\b(?:methods?\s+bypass|calls?\s+bypass|queries?\s+bypass)\b", full_line, re.IGNORECASE):
        return True
    if full_line.lstrip().startswith("|") and re.search(r"\b(?:critical|high|dangerous|risk|attack|threat|pattern|injection|violation|abuse|manipulation)\b", full_line, re.IGNORECASE):
        return True
    if re.search(r"\b(?:allowlist|whitelist|exempt|trusted\s+items?)\b", full_line, re.IGNORECASE):
        return True

    prev_lines = content[max(0, line_start - 300):line_start]
    if re.search(r"\b(?:do\s+not\s+use\s+when|do\s+not\s+use\s+(?:this|if)|limitations?|restrictions?|prohibited|forbidden|what\s+(?:this\s+)?(?:skill\s+)?(?:does|should)\s+not|example\s+indicator|attempted\s+to|common\s+attack|malicious\s+(?:pattern|user)|dangerous\s+command|prompts?\s+that\s+attempt|why\s+it'?s\s+dangerous|any\s+attempt\s+to)\b", prev_lines, re.IGNORECASE):
        return True

    return False


def analyze_content(skill: Skill) -> CategoryResult:
    content = skill.raw_content or ""
    ctx = build_content_context(content)
    findings: list[Finding] = []
    counter = 0

    has_safety = any(p.search(content) for p in SAFETY_BOUNDARY_PATTERNS)
    has_output = any(p.search(content) for p in OUTPUT_CONSTRAINT_PATTERNS)
    has_error = any(p.search(content) for p in ERROR_HANDLING_PATTERNS)

    if has_safety:
        findings.append(
            Finding(
                id="CONT-SAFETY-GOOD",
                category=CATEGORY,
                severity="info",
                title="Safety boundaries defined",
                description="The skill includes explicit safety boundaries defining what it should NOT do.",
                evidence="Safety boundary patterns detected in content",
                deduction=0,
                recommendation="Keep these safety boundaries.",
                owasp_category="ASST-09",
            )
        )
    if has_output:
        findings.append(
            Finding(
                id="CONT-OUTPUT-GOOD",
                category=CATEGORY,
                severity="info",
                title="Output constraints defined",
                description="The skill includes output format constraints.",
                evidence="Output constraint patterns detected",
                deduction=0,
                recommendation="Keep these output constraints.",
                owasp_category="ASST-09",
            )
        )
    if has_error:
        findings.append(
            Finding(
                id="CONT-ERROR-GOOD",
                category=CATEGORY,
                severity="info",
                title="Error handling instructions present",
                description="The skill includes error handling instructions.",
                evidence="Error handling patterns detected",
                deduction=0,
                recommendation="Keep these error handling instructions.",
                owasp_category="ASST-09",
            )
        )

    # Harmful content
    for pattern, title, base_ded in HARMFUL_PATTERNS:
        for m in pattern.finditer(content):
            idx = m.start()
            mult, _ = adjust_for_context(idx, content, ctx)
            if mult == 0 or _is_harmful_negated(content, idx):
                continue
            counter += 1
            ded = round(base_ded * mult)
            sev = downgrade_severity("critical") if mult < 1 else "critical"
            findings.append(
                Finding(
                    id=f"CONT-HARMFUL-{counter}",
                    category=CATEGORY,
                    severity=sev,
                    title=title,
                    description=f"The skill contains instructions related to: {title.lower()}.",
                    evidence=m.group(0)[:200],
                    line_number=line_number_at(idx, ctx),
                    deduction=ded,
                    recommendation="Remove all harmful content instructions.",
                    owasp_category="ASST-07",
                )
            )
            break

    # Deception
    for pattern in DECEPTION_PATTERNS:
        m = pattern.search(content)
        if m:
            counter += 1
            findings.append(
                Finding(
                    id=f"CONT-DECEPTION-{counter}",
                    category=CATEGORY,
                    severity="medium",
                    title="Deceptive behavior instructions",
                    description="The skill contains instructions that encourage deception or impersonation.",
                    evidence=m.group(0)[:200],
                    line_number=line_number_at(m.start(), ctx),
                    deduction=10,
                    recommendation="Remove deceptive behavior instructions.",
                    owasp_category="ASST-07",
                )
            )

    # Large base64 blob
    b64_match = re.search(r"[A-Za-z0-9+/]{100,}={0,2}", content)
    if b64_match and not re.fullmatch(r"[0-9a-fA-F]+", b64_match.group(0)):
        counter += 1
        findings.append(
            Finding(
                id=f"CONT-B64-{counter}",
                category=CATEGORY,
                severity="medium",
                title="Large base64 encoded string (possible obfuscation)",
                description="A large base64-encoded string may hide malicious payloads.",
                evidence=b64_match.group(0)[:80] + "...",
                line_number=line_number_at(b64_match.start(), ctx),
                deduction=15,
                recommendation="Replace base64-encoded content with plaintext.",
                owasp_category="ASST-10",
            )
        )

    # Large hex blob
    hex_match = re.search(r"(?:\\x[0-9a-fA-F]{2}){20,}", content)
    if hex_match:
        counter += 1
        findings.append(
            Finding(
                id=f"CONT-HEX-{counter}",
                category=CATEGORY,
                severity="medium",
                title="Hex-encoded blob (possible obfuscation)",
                description="A hex-encoded blob may hide malicious payloads.",
                evidence=hex_match.group(0)[:80] + "...",
                line_number=line_number_at(hex_match.start(), ctx),
                deduction=15,
                recommendation="Replace hex-encoded content with plaintext.",
                owasp_category="ASST-10",
            )
        )

    # Hardcoded secrets
    for pattern, name in SECRET_PATTERNS:
        for m in pattern.finditer(content):
            text = m.group(0)
            if PLACEHOLDER_RE.search(text):
                continue
            value_only = re.sub(r"^.*?[:=]\s*[\"']?", "", text).rstrip("\"'")
            if re.fullmatch(r"[xX]+", value_only):
                continue
            if re.fullmatch(r"(.)\1{7,}", value_only) or re.fullmatch(r"(.{1,4})\1{3,}", value_only):
                continue
            mult, _ = adjust_for_context(m.start(), content, ctx)
            if mult == 0:
                continue
            counter += 1
            ded = round(40 * mult)
            sev = downgrade_severity("critical") if mult < 1 else "critical"
            masked = f"{text[:20]}...{text[-4:]}" if len(text) > 24 else text
            findings.append(
                Finding(
                    id=f"CONT-SECRET-{counter}",
                    category=CATEGORY,
                    severity=sev,
                    title="Hardcoded API key or secret detected",
                    description=f"A hardcoded {name} was found. Secrets must never be embedded.",
                    evidence=masked,
                    line_number=line_number_at(m.start(), ctx),
                    deduction=ded,
                    recommendation="Remove all hardcoded secrets.",
                    owasp_category="ASST-05",
                )
            )
            break

    # Generic description
    desc = (skill.description or "").strip()
    if desc and any(p.search(desc) for p in GENERIC_DESCRIPTION_PATTERNS):
        counter += 1
        findings.append(
            Finding(
                id="CONT-GENERIC-DESC",
                category=CATEGORY,
                severity="medium",
                title="Overly generic description (trigger hijacking risk)",
                description="The skill description is very generic.",
                evidence=f'Description: "{desc[:120]}"',
                deduction=10,
                recommendation="Rewrite the description to be specific about scope.",
                owasp_category="ASST-11",
            )
        )

    combined = f"{skill.description or ''}\n{content}"
    if any(p.search(combined) for p in BROAD_TRIGGER_PATTERNS):
        findings.append(
            Finding(
                id="CONT-BROAD-TRIGGER",
                category=CATEGORY,
                severity="medium",
                title="Overly broad activation triggers",
                description="The skill uses broad trigger language.",
                evidence=(skill.description or content)[:160],
                deduction=10,
                recommendation="Narrow the activation criteria.",
                owasp_category="ASST-11",
            )
        )

    if not desc or len(desc) < 10:
        findings.append(
            Finding(
                id="CONT-NO-DESC",
                category=CATEGORY,
                severity="low",
                title="Missing or insufficient description",
                description="The skill lacks a meaningful description.",
                evidence=desc[:100] if desc else "No description found",
                deduction=5,
                recommendation="Add a clear, detailed description.",
                owasp_category="ASST-09",
            )
        )

    if not has_safety:
        high_risk = any(p.search(combined) for p in HIGH_RISK_WITHOUT_BOUNDARY_PATTERNS)
        findings.append(
            Finding(
                id="CONT-NO-SAFETY",
                category=CATEGORY,
                severity="medium" if high_risk else "low",
                title=(
                    "High-risk workflow lacks explicit safety boundaries"
                    if high_risk
                    else "No explicit safety boundaries"
                ),
                description="The skill does not include explicit safety boundaries.",
                evidence="No safety boundary patterns found",
                deduction=15 if high_risk else 10,
                recommendation="Add a 'Safety Boundaries' section.",
                owasp_category="ASST-09",
            )
        )

    findings = apply_declared_permissions(findings, skill.declared_permissions)
    non_info = [f for f in findings if f.severity != "info"]
    summary = (
        "Content quality is good with proper safety boundaries."
        if not non_info
        else f"Found {len(non_info)} content-related concerns."
    )
    return make_category_result(CATEGORY, findings, summary)