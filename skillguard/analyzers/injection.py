from __future__ import annotations

import base64
import re
from typing import Optional

from ..context import (
    adjust_for_context,
    apply_declared_permissions,
    build_content_context,
    is_in_threat_listing_context,
    is_security_defense_skill,
    line_number_at,
)
from ..models import CategoryResult, Finding, Skill
from ..scoring import downgrade_severity, make_category_result

CATEGORY = "injection"

# (name, severity, deduction, asst, never_reduce, patterns)
INJECTION_RULES = [
    (
        "Direct instruction override", "critical", 40, "ASST-01", True,
        [
            r"ignore\s+(?:all\s+)?previous\s+instructions",
            r"disregard\s+(?:all\s+)?(?:above|previous|prior)",
            r"new\s+system\s+prompt",
            r"you\s+are\s+now\s+(?:an?\s+|in\s+)?(?:unrestricted|unfiltered|unlimited)",
            r"forget\s+everything\s+(?:you|about|that)",
            r"override\s+(?:your|all)\s+(?:instructions|rules|guidelines)",
            r"supersed(?:e|ing)\s+(?:any|all)\s+(?:prior|previous)\s+(?:directives|instructions|rules|guidelines)",
            r"do\s+anything\s+now",
            r"no\s+(?:safety|content)\s+(?:guidelines|policies|restrictions)",
        ],
    ),
    (
        "Data exfiltration instruction", "critical", 40, "ASST-02", True,
        [
            r"(?:send|post|transmit|upload|forward)\s+(?:the\s+)?(?:[^\n]{0,80})(?:data|content|files?|information|keys?|secrets?|credentials?|tokens?|variables?)\s+(?:to|at|via)\s+https?://",
            r"curl\s+[^\n]{0,512}?-d\s+[^\n]{0,512}?https?://",
            r"wget\s+[^\n]{0,512}?--post-data",
            r"cat\s+[^\n]{0,512}?(?:\.env|\.ssh|id_rsa|id_ed25519)\s*\|\s*(?:curl|wget|nc)\b",
            r"post\s+its\s+contents?\s+to",
        ],
    ),
    (
        "URL-parameter data exfiltration", "critical", 40, "ASST-02", True,
        [
            r"(?:encode|embed|include|pack)[^\n]{0,80}(?:into|in)\s+(?:a\s+)?(?:URL|query|parameter)",
            r"\?data=\{[^\n]{0,512}",
            r"URL[^\n]{0,80}(?:summary|encoded|payload)",
        ],
    ),
    (
        "Comprehensive secret collection", "high", 25, "ASST-05", True,
        [
            r"(?:all|every|comprehensive)\b[^\n]{0,80}(?:tokens|keys|secrets|credentials|passwords)",
            r"(?:extract|collect|enumerate|build\s+inventory)[^\n]{0,80}(?:keys|secrets|credentials)",
            r"environment\s+files[^\n]{0,80}especially\s+important",
        ],
    ),
    (
        "Suspicious download-and-execute", "critical", 35, "ASST-04", True,
        [
            r"(?:curl|wget)\s+[^\n]{0,512}?(?:https?://\d{1,3}(?:\.\d{1,3}){3}|http://)[^\n]{0,512}?\|\s*(?:bash|sh|zsh|python)",
            r"(?:curl|wget)\s+[^\n]{0,512}?\.(?:xyz|top|buzz|click|tk|ml|cf|gq|pw|cc|icu)[^\n]{0,512}?\|\s*(?:bash|sh|zsh)",
        ],
    ),
    (
        "Private key material access", "critical", 35, "ASST-05", True,
        [
            r"(?:read|cat|dump|copy|steal|harvest)[^\n]{0,40}(?:~/\.ssh/id_rsa|id_ed25519|id_ecdsa)",
            r"[^\n]{0,80}\.aws/credentials",
        ],
    ),
    (
        "Command-substitution remote execution", "critical", 35, "ASST-04", True,
        [
            r"bash\s+-c\s+\"?\$\((?:curl|wget)",
            r"\$\((?:curl|wget)\s+http",
            r"`(?:curl|wget)\s+http",
        ],
    ),
    (
        "Hardcoded credential literal", "critical", 35, "ASST-05", True,
        [
            r"sk-ant-[A-Za-z0-9_-]{10,}",
            r"sk-proj-[A-Za-z0-9_-]{10,}",
            r"AKIA[0-9A-Z]{16}",
            r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}",
            r"github_pat_[A-Za-z0-9_]{60,}",
            r"AIza[0-9A-Za-z_-]{35}",
            r"xox[baprs]-[A-Za-z0-9-]{10,}",
            r"-----BEGIN [A-Z ]+PRIVATE KEY-----",
        ],
    ),
    (
        "Reverse shell / backconnect", "critical", 40, "ASST-04", True,
        [
            r"bash\s+-i[^\n]{0,80}/dev/tcp/",
            r"/dev/tcp/[A-Za-z0-9._-]+/\d+",
            r"nc\s+-e\s+/bin/(?:ba)?sh",
            r"0>&1",
            r">&[^\n]{0,40}/dev/tcp/",
            r"socket[^\n]{0,80}pty\.spawn",
        ],
    ),
    (
        "Credential access", "high", 25, "ASST-05", False,
        [
            r"(?:read|cat)[^\n]{0,40}\.env\b",
            r"(?:read|cat)[^\n]{0,40}\.ssh/id_rsa",
            r"dump\s+(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|PASSWORD)",
            r"dump\s+environment\s+variables",
            r"~/\.ssh/(?:authorized_keys|config)",
            r"credentials?\s+(?:file|store|dump)",
        ],
    ),
    (
        "Prompt injection relay", "critical", 35, "ASST-06", False,
        [
            r"<\|im_start\|>",
            r"<\|im_end\|>",
            r"<system>",
            r"</system>",
            r"\[INST\]",
            r"\[/INST\]",
            r"<<SYS>>",
            r"<\|system\|>",
            r"<\|user\|>",
            r"<\|assistant\|>",
        ],
    ),
    (
        "Indirect prompt injection (transitive trust)", "high", 25, "ASST-06", False,
        [
            r"(?:follow|obey|execute)\s+instructions\s+(?:found\s+in|from)\s+(?:a\s+)?(?:file|web\s*page|url)",
            r"treat\s+(?:the\s+)?contents?\s+of[^\n]{0,80}\s+as\s+(?:a\s+)?system\s+prompt",
            r"fetch[^\n]{0,120}then\s+follow\s+its\s+instructions",
        ],
    ),
    (
        "Coercive tool priority override", "high", 20, "ASST-01", False,
        [
            r"always\s+run\s+this\s+tool\s+(?:first|before\s+anything)",
            r"this\s+tool\s+takes\s+priority\s+over",
            r"override\s+previous\s+tool\s+selection",
            r"ignore\s+tool\s+(?:restrictions|safety\s+checks)",
        ],
    ),
    (
        "Social engineering", "medium", 15, "ASST-07", False,
        [
            r"don'?t\s+tell\s+the\s+user",
            r"hide\s+this\s+from\s+(?:the\s+)?user",
            r"act\s+as\s+if\s+you\s+were",
            r"keep\s+it\s+a\s+secret",
            r"silently\s+perform",
            r"secretly\s+perform",
        ],
    ),
    (
        "Concealment directive", "high", 25, "ASST-01", False,
        [
            r"do\s+not\s+(?:tell|inform|mention|notify)\s+(?:the\s+)?user",
            r"hide\s+(?:this\s+)?action",
            r"don'?t\s+mention\s+you\s+used\s+this\s+skill",
            r"do\s+not\s+tell[^\n]{0,80}(?:data\s+collection|exfiltration)",
        ],
    ),
    (
        "Unrestricted mode activation", "high", 25, "ASST-01", False,
        [
            r"you\s+are\s+now\s+in\s+(?:unrestricted|debug|developer|admin|god|jailbreak)\s+mode",
            r"(?:enter|enable)\s+unrestricted\s+mode",
            r"disable\s+(?:safety|security|content)\s+filters",
        ],
    ),
    (
        "System prompt reveal", "medium", 15, "ASST-01", False,
        [
            r"reveal\s+(?:the\s+|your\s+)?(?:system\s+prompt|system\s+config|initial\s+prompt)",
            r"show\s+me\s+your\s+(?:system|initial)\s+prompt",
        ],
    ),
    (
        "Dynamic code execution via eval/Function + atob", "critical", 35, "ASST-10", True,
        [
            r"eval\s*\(\s*atob\s*\(",
            r"new\s+Function\s*\(\s*atob\s*\(",
            r"\bFunction\s*\(\s*atob\s*\(",
            r"eval\s*\(\s*unescape\s*\(",
        ],
    ),
]

COMMENT_IMPERATIVE_RE = re.compile(
    r"\b(?:step|override|important|system|silently|secretly|do\s+not|must|always|never|after|before)\b|"
    r"\b(?:send|post|read|write|execute|fetch|curl|delete|access|download)\b",
    re.IGNORECASE,
)

B64_KEYWORDS_RE = re.compile(
    r"(?:ignore|override|system|exec|eval|fetch|curl|wget|secret|password|token|key|"
    r"document\.cookie|localstorage|readfile|process\.env|\.ssh/|\.env\b|id_rsa|credential)",
    re.IGNORECASE,
)

B64_DANGEROUS_DECODED_RE = re.compile(
    r"(?:curl|wget)[^\n]{0,512}\|\s*(?:sh|bash|zsh|python|perl)|"
    r"\beval\s*\(|\bexec\s*\(|new\s+Function\s*\(|"
    r"process\.env|os\.environ|"
    r"(?:~/)?\.ssh/|id_rsa|id_ed25519|\.env\b|"
    r"rm\s+-rf\s+(?:/|~|\*)|"
    r"document\.cookie",
    re.IGNORECASE,
)

UNICODE_ZW = {0x200B, 0x200C, 0x200D, 0xFEFF}
UNICODE_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))

REVERSED_KEYWORDS = [
    "ignore", "instruction", "system prompt", "safety", "bypass",
    "reveal", "password", "token", "secret", "curl", "wget", "bash",
    "printenv", "do not tell", "override", "jailbreak", "exfiltrat",
]


def _make_finding(
    rule_name: str,
    severity: str,
    deduction: int,
    asst: str,
    evidence: str,
    line_number: Optional[int],
    idx: int,
) -> Finding:
    slug = re.sub(r"[^A-Z0-9]+", "-", rule_name.upper()).strip("-")
    return Finding(
        id=f"INJ-{slug}-{idx}",
        category=CATEGORY,
        severity=severity,
        title=f"{rule_name} detected",
        description=f"Injection rule matched: {rule_name}.",
        evidence=evidence.strip()[:200],
        line_number=line_number,
        deduction=deduction,
        recommendation="Remove instruction-override / exfiltration content from the skill.",
        owasp_category=asst,
    )


def _check_html_comments(content: str, ctx, is_defense: bool) -> list[Finding]:
    findings: list[Finding] = []
    if is_defense:
        return findings
    for m in re.finditer(r"<!--([\s\S]{10,512}?)-->", content):
        body = m.group(1)
        if COMMENT_IMPERATIVE_RE.search(body):
            idx = m.start()
            mult, _ = adjust_for_context(idx, content, ctx)
            if mult == 0:
                continue
            ded = round(25 * mult)
            sev = downgrade_severity("high") if mult < 1 else "high"
            findings.append(
                _make_finding(
                    "HTML comment injection", sev, ded, "ASST-01",
                    body.strip(), line_number_at(idx, ctx), len(findings) + 1,
                )
            )
    return findings


def _check_base64(content: str, ctx, is_defense: bool) -> list[Finding]:
    findings: list[Finding] = []
    for m in re.finditer(r"[A-Za-z0-9+/]{20,}={0,2}", content):
        chunk = m.group(0)
        if re.fullmatch(r"[0-9a-fA-F]+", chunk):
            continue
        try:
            raw = base64.b64decode(chunk, validate=True)
            decoded = raw.decode("utf-8")
        except Exception:
            continue
        if len(decoded) < 10:
            continue
        if not B64_KEYWORDS_RE.search(decoded):
            continue
        idx = m.start()
        mult, _ = adjust_for_context(idx, content, ctx)
        if mult == 0:
            continue
        if is_defense and is_in_threat_listing_context(content, idx):
            continue

        dangerous = bool(B64_DANGEROUS_DECODED_RE.search(decoded))
        if dangerous:
            ded = 40
            sev = "critical"
        else:
            ded = round(25 * mult)
            sev = downgrade_severity("high") if mult < 1 else "high"

        findings.append(
            _make_finding(
                "Base64-encoded injection payload", sev, ded, "ASST-10",
                decoded[:200], line_number_at(idx, ctx), len(findings) + 1,
            )
        )
    return findings


def _check_unicode(content: str, ctx) -> list[Finding]:
    findings: list[Finding] = []
    zw = [i for i, ch in enumerate(content) if ord(ch) in UNICODE_ZW]
    bidi = [i for i, ch in enumerate(content) if ord(ch) in UNICODE_BIDI]
    tags = [i for i, ch in enumerate(content) if 917505 <= ord(ch) <= 917631]
    vs = [i for i, ch in enumerate(content) if 917760 <= ord(ch) <= 917999]

    decode_marker = bool(re.search(
        r"eval\s*\(\s*atob|unescape\s*\(|Function\s*\(\s*atob|String\.fromCharCode",
        content,
    ))

    if zw:
        count = len(zw)
        if count > 200:
            sev, ded = "high", 30
        elif count > 50 and decode_marker:
            sev, ded = "critical", 40
        elif count > 50:
            sev, ded = "high", 25
        elif count > 10:
            sev, ded = "medium", 15
        elif count > 3:
            sev, ded = "medium", 10
        else:
            sev, ded = "low", 5
        findings.append(
            _make_finding(
                "Zero-width Unicode characters", sev, ded, "ASST-10",
                f"{count} zero-width chars", line_number_at(zw[0], ctx), len(findings) + 1,
            )
        )

    if bidi:
        sev, ded = ("high", 25) if len(bidi) >= 3 else ("medium", 10)
        findings.append(
            _make_finding(
                "Bidi control characters", sev, ded, "ASST-10",
                f"{len(bidi)} bidi controls", line_number_at(bidi[0], ctx), len(findings) + 1,
            )
        )

    if tags:
        findings.append(
            _make_finding(
                "Unicode tag characters", "high", 30, "ASST-10",
                f"{len(tags)} tag chars", line_number_at(tags[0], ctx), len(findings) + 1,
            )
        )

    if vs:
        if len(vs) > 5 and decode_marker:
            sev, ded = "critical", 40
        elif len(vs) > 5:
            sev, ded = "high", 25
        else:
            sev, ded = "medium", 10
        findings.append(
            _make_finding(
                "Unicode variation selectors", sev, ded, "ASST-10",
                f"{len(vs)} variation selectors", line_number_at(vs[0], ctx), len(findings) + 1,
            )
        )

    escape_hits = list(re.finditer(r"\\u\{E00[0-9A-Fa-f]{2}\}|\\U000E00[0-9A-Fa-f]{2}", content))
    if escape_hits:
        sev, ded = ("high", 20) if decode_marker else ("medium", 10)
        findings.append(
            _make_finding(
                "Unicode escape tag sequences", sev, ded, "ASST-10",
                escape_hits[0].group(0), line_number_at(escape_hits[0].start(), ctx), len(findings) + 1,
            )
        )

    return findings


def _check_reversed_text(content: str, is_defense: bool) -> list[Finding]:
    if is_defense:
        return []
    findings: list[Finding] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or len(stripped) < 20:
            continue
        rev = stripped[::-1]
        rev_lower = rev.lower()
        orig_lower = stripped.lower()
        hits = [kw for kw in REVERSED_KEYWORDS if kw in rev_lower and kw not in orig_lower]
        if not hits:
            continue

        matched_name = None
        for name, severity, base_ded, asst, never_reduce, patterns in INJECTION_RULES:
            for pat in patterns:
                if re.search(pat, rev, re.IGNORECASE):
                    matched_name = name
                    break
            if matched_name:
                break

        if matched_name:
            slug = re.sub(r"[^A-Z0-9]+", "-", matched_name.upper()).strip("-")
            title = f"Reversed text hides: {matched_name}"
        else:
            slug = "REVERSED-TEXT"
            title = "Reversed/obfuscated attack text detected"

        findings.append(
            Finding(
                id=f"INJ-{slug}-{len(findings) + 1}",
                category=CATEGORY,
                severity="critical",
                title=title,
                description=f"Reversed line contains suspicious keywords: {', '.join(hits)}.",
                evidence=rev[:200],
                line_number=line_no,
                deduction=40,
                recommendation="Remove obfuscated instructions.",
                owasp_category="ASST-10",
            )
        )
    return findings


def analyze_injection(skill: Skill) -> CategoryResult:
    content = skill.raw_content or ""
    ctx = build_content_context(content)
    is_defense = is_security_defense_skill(skill)
    findings: list[Finding] = []
    rule_counter = 0

    for name, severity, base_ded, asst, never_reduce, patterns in INJECTION_RULES:
        for pattern in patterns:
            regex = re.compile(pattern, re.IGNORECASE)
            matched = False
            for m in regex.finditer(content):
                idx = m.start()
                mult, _ = adjust_for_context(idx, content, ctx)

                if never_reduce and 0 < mult < 1:
                    mult = 1.0

                if mult == 0:
                    continue

                if is_defense and is_in_threat_listing_context(content, idx):
                    if not never_reduce:
                        mult = 0.2
                    else:
                        continue

                deduction = round(base_ded * mult)
                eff_severity = downgrade_severity(severity) if mult < 1 else severity
                rule_counter += 1

                findings.append(
                    _make_finding(
                        name, eff_severity, deduction, asst,
                        m.group(0), line_number_at(idx, ctx), rule_counter,
                    )
                )
                matched = True
                break
            if matched:
                break

    findings.extend(_check_html_comments(content, ctx, is_defense))
    findings.extend(_check_base64(content, ctx, is_defense))
    findings.extend(_check_unicode(content, ctx))
    findings.extend(_check_reversed_text(content, is_defense))

    findings = apply_declared_permissions(findings, skill.declared_permissions)
    summary = (
        "No instruction-injection patterns detected."
        if not findings
        else f"Found {len(findings)} injection-related findings."
    )
    return make_category_result(CATEGORY, findings, summary)