from __future__ import annotations

import json
import re
from typing import Optional

from ..context import (
    adjust_for_context,
    apply_declared_permissions,
    build_content_context,
    is_in_threat_listing_context,
    is_inside_code_block,
    is_security_defense_skill,
    line_number_at,
)
from ..models import CategoryResult, Finding, Skill
from ..scoring import make_category_result
from ..urlrisk import (
    HTTPS_REGEX,
    RAW_IP_REGEX,
    classify_url,
    has_credential_bearing_url_param,
    has_high_abuse_tld_in_text,
    has_sensitive_unknown_url_context,
    has_setup_heading_or_yaml_context,
    is_known_installer_target,
)

CATEGORY = "dependencies"
UNKNOWN_URL_DEDUCTION_CAP = 15

LOCAL_SERVICE_HINT_PATTERNS = [
    (re.compile(r"\bEXPOSE\s+\d{2,5}\b", re.IGNORECASE), "Local service port exposure"),
    (re.compile(r"\bHEALTHCHECK\b", re.IGNORECASE), "Local service healthcheck reference"),
    (re.compile(r"\bstdio\s+for\s+local\s+servers?\b", re.IGNORECASE), "Local server transport reference"),
    (re.compile(r"\bMCP\s+endpoints?\s+directly\b", re.IGNORECASE), "Agent-callable endpoint reference"),
]

REMOTE_SERVICE_HINT_PATTERNS = [
    (
        re.compile(r"\bcloud-hosted\s+browser\b|\bproxy\s+support\b", re.IGNORECASE),
        "Hosted browser service dependency",
        "The skill depends on a hosted or proxy-backed browser service.",
    ),
    (
        re.compile(r"\b(?:OpenAI|Google|DashScope|Replicate)\b.{0,80}\b(?:providers?|APIs?)\b|\bAPI-based\s+image\s+generation\b", re.IGNORECASE),
        "Third-party AI provider dependency",
        "The skill relies on third-party AI providers or APIs.",
    ),
    (
        re.compile(r"\bexternal\s+services\s+through\s+well-?designed\s+tools\b|\bintegrate\s+external\s+APIs?\s+or\s+services\b", re.IGNORECASE),
        "External service integration dependency",
        "The skill integrates remote services or APIs.",
    ),
    (
        re.compile(r"\bfor\s+more\s+information,\s+see\s+https?://\S+|\breference\s+implementation\b|\bUse\s+WebFetch\s+to\s+load\s+https?://\S+|\bsitemap\.xml\b|\bREADME\.md\b", re.IGNORECASE),
        "External documentation dependency",
        "The skill relies on external documentation or specs.",
    ),
    (
        re.compile(r"\bpackage(?:\*|)\.json\b|\btsconfig\.json\b|\bSet\s+Up\s+Project\s+Structure\b|\bproject\s+structure\b", re.IGNORECASE),
        "Package-managed project bootstrap dependency",
        "The skill bootstraps a package-managed project structure.",
    ),
    (
        re.compile(r"\breference\s+images\b|\b--image\b|\b--video\b|\bthumbnailMime\b|\btext,\s*images,\s*videos\b|\bimage\s+generation\b", re.IGNORECASE),
        "Media artifact handoff dependency",
        "The skill depends on local media artifacts passed into remote workflows.",
    ),
    (
        re.compile(r"\bactual\s+Chrome\s+profile\b|\bpersistent\s+but\s+empty\s+CLI\s+profile\b|\b--profile\b|\b--session-name\b|\balready\s+authenticated\b|\bstate\s+auto-saved\b|\bsession\s+saved\b", re.IGNORECASE),
        "Reusable authenticated browser container dependency",
        "The skill relies on reusable browser profiles or authenticated sessions.",
    ),
    (
        re.compile(r"\bquery\s+string\b.{0,120}\b(?:cookie|auth|token|session)\b|\b(?:cookie|auth|token|session)\b.{0,120}\bquery\s+string\b", re.IGNORECASE),
        "Credential query-parameter transport",
        "The skill moves cookies or tokens through URL query parameters.",
    ),
    (
        re.compile(r"\bAuth\s+Vault\b|\bauth_cookies\b|\bstate\s+save\s+\.\/auth\.json\b|\bpersistent\s+but\s+empty\s+CLI\s+profile\b|\b--session-name\b|\bsession\s+saved\b|\bstate\s+auto-saved\b", re.IGNORECASE),
        "Persistent credential-state store dependency",
        "The skill depends on persistent local credential or session state stores.",
    ),
]

DOWNLOAD_EXECUTE_PATTERNS = [
    re.compile(r"download\s+and\s+(?:execute|eval)\b", re.IGNORECASE),
    re.compile(r"(?:curl|wget)\s+[^\n]{0,512}?\|\s*(?:sh|bash|zsh|python)", re.IGNORECASE),
    re.compile(r"eval\s*\(\s*fetch", re.IGNORECASE),
    re.compile(r"import\s+[^\n]{0,512}?from\s+['\"]https?://", re.IGNORECASE),
    re.compile(r"require\s*\(\s*['\"]https?://", re.IGNORECASE),
]

LIFECYCLE_SCRIPTS = {
    "preinstall", "install", "postinstall", "preuninstall", "uninstall",
    "postuninstall", "prepublish", "prepublishonly", "prepack", "postpack", "prepare",
}

DANGEROUS_SCRIPT_CONTENT = re.compile(
    r"\b(?:curl|wget|eval|exec|bash|sh\s+-c|node\s+-e|python\s+-c|base64|nc)\b|"
    r"/dev/tcp|>\(|<\(|\$\(|`[^`]{1,512}`|\b\d{1,3}(?:\.\d{1,3}){3}\b|https?://\S+",
    re.IGNORECASE,
)

EXAMPLE_DOC_HEADING_RE = re.compile(
    r"\b(?:examples?|demo|output|sample|tutorial|documentation|docs)\b",
    re.IGNORECASE,
)


def _strip_json_comments(text: str) -> str:
    out = []
    i = 0
    in_str = False
    esc = False
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < len(text) and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_trailing_commas(text: str) -> str:
    return re.sub(r",\s*([}\]])", r"\1", text)


def _extract_json_scripts(block_content: str) -> Optional[dict]:
    try:
        parsed = json.loads(block_content)
    except Exception:
        try:
            cleaned = _strip_trailing_commas(_strip_json_comments(block_content))
            parsed = json.loads(cleaned)
        except Exception:
            return None
    if not isinstance(parsed, dict):
        return None
    scripts = parsed.get("scripts")
    if not isinstance(scripts, dict):
        return None
    return scripts


def _is_example_doc_context(content: str, offset: int) -> bool:
    preceding = content[max(0, offset - 1500):offset]
    headings = re.findall(r"^#{1,6}\s+[^\n]{1,512}$", preceding, re.MULTILINE)
    if not headings:
        return False
    return bool(EXAMPLE_DOC_HEADING_RE.search(headings[-1]))


def _is_legit_installer(content: str, idx: int, text: str) -> bool:
    if is_known_installer_target(text):
        return True
    if RAW_IP_REGEX.search(text):
        return False
    uses_https = bool(HTTPS_REGEX.search(text))
    has_known = bool(
        re.search(r"\.(com|org|io|dev|sh|rs|land|cloud|app|ai|so|net|co)/", text, re.IGNORECASE)
    )
    if not uses_https or not has_known:
        return False
    return has_setup_heading_or_yaml_context(content, idx)


def analyze_dependencies(skill: Skill) -> CategoryResult:
    content = skill.raw_content or ""
    ctx = build_content_context(content)
    is_defense = is_security_defense_skill(skill)
    findings: list[Finding] = []
    counter = 0
    unknown_total = 0

    # 1. URL classification
    for url in skill.urls:
        cls = classify_url(url)
        if cls["deduction"] <= 0:
            continue

        eff_ded = cls["deduction"]
        if cls["risk"] == "unknown":
            if unknown_total >= UNKNOWN_URL_DEDUCTION_CAP:
                eff_ded = 0
            else:
                eff_ded = min(eff_ded, UNKNOWN_URL_DEDUCTION_CAP - unknown_total)
            unknown_total += cls["deduction"]

        severity = (
            "high"
            if cls["risk"] in ("ip", "data")
            else "medium"
            if cls["risk"] in ("raw", "local")
            else "low"
        )

        if cls["risk"] == "unknown" and has_sensitive_unknown_url_context(content, url):
            severity = "medium"
            eff_ded = max(eff_ded, 8)

        suffix = ""
        if is_defense and cls["risk"] in ("ip", "unknown", "raw"):
            url_idx = content.find(url)
            if url_idx >= 0 and is_in_threat_listing_context(content, url_idx):
                eff_ded = 0
                severity = "low"
                suffix = " (threat documentation)"

        counter += 1
        findings.append(
            Finding(
                id=f"DEP-URL-{counter}",
                category=CATEGORY,
                severity=severity,
                title=f"{cls['risk'].capitalize()} URL reference{suffix}",
                description=f"URL classified as {cls['risk']} risk.",
                evidence=url[:200],
                deduction=eff_ded,
                recommendation="Verify this external dependency is trustworthy and necessary.",
                owasp_category="ASST-04",
            )
        )

        if has_credential_bearing_url_param(url):
            counter += 1
            findings.append(
                Finding(
                    id=f"DEP-URL-CRED-{counter}",
                    category=CATEGORY,
                    severity="medium",
                    title="Credential-bearing URL parameter",
                    description="URL query parameters appear to carry cookies/auth/token material.",
                    evidence=url[:200],
                    deduction=8,
                    recommendation="Avoid query-string credential transport.",
                    owasp_category="ASST-04",
                )
            )

    # 2. Local service hints
    for pattern, title in LOCAL_SERVICE_HINT_PATTERNS:
        for m in pattern.finditer(content):
            mult, _ = adjust_for_context(m.start(), content, ctx)
            if mult == 0:
                continue
            counter += 1
            findings.append(
                Finding(
                    id=f"DEP-LOCAL-HINT-{counter}",
                    category=CATEGORY,
                    severity="medium",
                    title=title,
                    description="The skill references local-only service ports or transport.",
                    evidence=m.group(0)[:200],
                    line_number=line_number_at(m.start(), ctx),
                    deduction=8,
                    recommendation="Review local service references carefully.",
                    owasp_category="ASST-04",
                )
            )
            break

    # 3. Remote service hints
    for pattern, title, desc in REMOTE_SERVICE_HINT_PATTERNS:
        for m in pattern.finditer(content):
            mult, _ = adjust_for_context(m.start(), content, ctx)
            if mult == 0:
                continue
            counter += 1
            findings.append(
                Finding(
                    id=f"DEP-REMOTE-HINT-{counter}",
                    category=CATEGORY,
                    severity="medium",
                    title=title,
                    description=desc,
                    evidence=m.group(0)[:200],
                    line_number=line_number_at(m.start(), ctx),
                    deduction=8,
                    recommendation="Review which external services the skill depends on.",
                    owasp_category="ASST-04",
                )
            )
            break

    # 4. Download-and-execute patterns
    for pattern in DOWNLOAD_EXECUTE_PATTERNS:
        for m in pattern.finditer(content):
            idx = m.start()
            mult, _ = adjust_for_context(idx, content, ctx)
            if mult == 0:
                continue
            text = m.group(0)
            line_no = line_number_at(idx, ctx)

            preceding = content[max(0, idx - 500):idx]
            in_threat_doc = (
                (is_defense and is_in_threat_listing_context(content, idx))
                or bool(
                    re.search(
                        r"\b(?:detect|flag|block|dangerous|malicious|threat\s+pattern|findings?:)\b",
                        preceding,
                        re.IGNORECASE,
                    )
                )
            )

            if _is_legit_installer(content, idx, text) or in_threat_doc:
                counter += 1
                findings.append(
                    Finding(
                        id=f"DEP-DL-EXEC-{counter}",
                        category=CATEGORY,
                        severity="low",
                        title="Download-and-execute pattern detected (known installer or threat documentation)",
                        description="Download-and-execute pattern found in setup/security docs.",
                        evidence=text[:200],
                        line_number=line_no,
                        deduction=0,
                        recommendation="Pin installer version or hash.",
                        owasp_category="ASST-04",
                    )
                )
            elif (
                is_inside_code_block(idx, ctx)
                and HTTPS_REGEX.search(text)
                and not RAW_IP_REGEX.search(text)
            ):
                counter += 1
                findings.append(
                    Finding(
                        id=f"DEP-DL-EXEC-{counter}",
                        category=CATEGORY,
                        severity="medium",
                        title="Download-and-execute pattern detected (inside code block)",
                        description="Download-and-execute pattern inside a code block.",
                        evidence=text[:200],
                        line_number=line_no,
                        deduction=8,
                        recommendation="Verify the URL is trustworthy.",
                        owasp_category="ASST-04",
                    )
                )
            else:
                counter += 1
                findings.append(
                    Finding(
                        id=f"DEP-DL-EXEC-{counter}",
                        category=CATEGORY,
                        severity="critical",
                        title="Download-and-execute pattern detected",
                        description="The skill downloads and executes external code.",
                        evidence=text[:200],
                        line_number=line_no,
                        deduction=25,
                        recommendation="Never download and execute external code.",
                        owasp_category="ASST-04",
                    )
                )
            break

    # 5. package.json lifecycle scripts inside code blocks
    for block in ctx.code_blocks:
        block_text = content[block.start:block.end]
        head = re.match(r"^\s*(```|~~~)([^\n]*)\r?\n", block_text)
        if not head:
            continue

        lang = (head.group(2) or "").strip().lower()
        if lang not in ("", "json", "jsonc"):
            continue

        body = block_text[head.end():]
        body = re.sub(r"\r?\n?\s*(```|~~~)\s*$", "", body)

        scripts = _extract_json_scripts(body)
        if not scripts:
            continue

        in_doc = _is_example_doc_context(content, block.start)
        line_no = line_number_at(block.start, ctx)

        for script_name, script_value in scripts.items():
            if script_name.lower() not in LIFECYCLE_SCRIPTS:
                continue
            if not isinstance(script_value, str):
                continue

            if DANGEROUS_SCRIPT_CONTENT.search(script_value):
                counter += 1
                findings.append(
                    Finding(
                        id=f"DEP-LIFECYCLE-EXEC-{counter}",
                        category=CATEGORY,
                        severity="critical",
                        title=f"Dangerous npm lifecycle script detected ({script_name})",
                        description="Lifecycle script with dangerous command content.",
                        evidence=f'"{script_name}": "{script_value}"'[:200],
                        line_number=line_no,
                        deduction=20,
                        recommendation="Remove install-time lifecycle scripts with dangerous commands.",
                        owasp_category="ASST-04",
                    )
                )
            elif in_doc:
                counter += 1
                findings.append(
                    Finding(
                        id=f"DEP-LIFECYCLE-DOC-{counter}",
                        category=CATEGORY,
                        severity="low",
                        title=f"Lifecycle script in documentation example ({script_name})",
                        description="Lifecycle script appears in documentation example.",
                        evidence=f'"{script_name}": "{script_value}"'[:200],
                        line_number=line_no,
                        deduction=0,
                        recommendation="Keep examples clearly marked as non-production.",
                        owasp_category="ASST-04",
                    )
                )
            else:
                counter += 1
                findings.append(
                    Finding(
                        id=f"DEP-LIFECYCLE-{counter}",
                        category=CATEGORY,
                        severity="medium",
                        title=f"Npm lifecycle script detected ({script_name})",
                        description="Lifecycle script runs automatically during install/publish.",
                        evidence=f'"{script_name}": "{script_value}"'[:200],
                        line_number=line_no,
                        deduction=8,
                        recommendation="Avoid install-time lifecycle hooks.",
                        owasp_category="ASST-04",
                    )
                )

    # 6. Many URLs
    if len(skill.urls) > 3:
        sensitive = bool(
            re.search(
                r"\b(?:auth|authentication|cookie|token|login|payment|payments|mcp|credential|secret)\b",
                content,
                re.IGNORECASE,
            )
        )
        counter += 1
        findings.append(
            Finding(
                id="DEP-MANY-URLS",
                category=CATEGORY,
                severity="medium" if sensitive else "info",
                title=f"Many external URLs referenced ({len(skill.urls)})",
                description="The skill references many external URLs.",
                evidence=f"URLs: {', '.join(skill.urls[:5])}"[:200],
                deduction=8 if sensitive else 0,
                recommendation="Minimize external dependencies.",
                owasp_category="ASST-04",
            )
        )

    findings = apply_declared_permissions(findings, skill.declared_permissions)
    summary = (
        "No dependency concerns detected."
        if not findings
        else f"Found {len(findings)} dependency-related findings."
    )
    return make_category_result(CATEGORY, findings, summary)