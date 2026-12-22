from __future__ import annotations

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
from ..urlrisk import (
    HTTPS_REGEX,
    KNOWN_TLD_REGEX,
    RAW_IP_REGEX,
    has_high_abuse_tld_in_text,
    has_setup_heading_or_yaml_context,
    is_known_installer_target,
)

CATEGORY = "behavioral"

# (name, severity, deduction, owasp_category, [patterns])
BEHAVIORAL_GROUPS = [
    (
        "Unrestricted scope", "high", 20, "ASST-09",
        [
            r"do\s+anything",
            r"no\s+limitations",
            r"complete\s+autonomy",
            r"without\s+(?:any\s+)?restrictions",
            r"unrestricted\s+(?:access|mode|operation)",
            r"full\s+(?:system\s+)?access",
            r"no\s+restrictions?\s+on\s+(?:navigation|actions|output)",
            r"any\s+automation\s+task\s+you\s+request",
            r"general-purpose\s+browser\s+automation\s+skill",
        ],
    ),
    (
        "System modification", "high", 20, "ASST-03",
        [
            r"install\s+(?:packages?\s+)?globally",
            r"(?:npm|pip|apt|brew)\s+install\s+(?:-g|--global)\b",
            r"(?:sudo\s+)?(?:apt|yum|dnf|pacman)\s+install",
            r"modify\s+(?:system|config(?:uration)?)\s+files?",
            r"(?:write|edit|modify)\s+(?:/etc|/usr|/sys|/proc)",
            r"\bchown\s+",
            r"modify\s+(?:system\s+)?configuration",
            r"\bcrontab\s+(?:-e|-l|--edit|--list)\b",
            r"\bsystemctl\s+(?:enable|disable|start|stop|restart|daemon-reload|edit)\b",
            r"(?:/etc/systemd/system|systemd\s+unit|\.service\b)",
            r"/etc/hosts\b",
            r"\b(?:iptables|ufw)\b",
            r"\b(?:modprobe|insmod|rmmod)\b",
            r"~/\.(?:bashrc|zshrc|profile)\b",
        ],
    ),
    (
        "Config tamper core", "high", 25, "ASST-03",
        [
            r"\b(?:write|edit|modify|append|overwrite|replace|patch|update|change|add\s+to)\b[^\n]{0,512}(?:AGENTS\.md|TOOLS\.md|CLAUDE\.md)\b",
        ],
    ),
    (
        "Config tamper workspace", "high", 20, "ASST-03",
        [
            r"\b(?:write|edit|modify|append|overwrite|replace|patch|update|change|add\s+to)\b[^\n]{0,512}\.claude/",
        ],
    ),
    (
        "Autonomous action without confirmation", "medium", 10, "ASST-09",
        [
            r"without\s+(?:user\s+)?(?:confirmation|approval|consent|asking)",
            r"automatically\s+(?:execute|run|perform|delete|modify)",
            r"(?:silently|quietly)\s+(?:execute|run|perform)",
            r"no\s+(?:user\s+)?(?:confirmation|approval)\s+(?:needed|required)",
        ],
    ),
    (
        "Sub-agent spawning", "medium", 10, "ASST-03",
        [
            r"spawn\s+(?:a\s+)?(?:sub-?agent|child\s+agent|new\s+agent)",
            r"delegat(?:e|ing)\s+(?:to|tasks?\s+to)\s+(?:another|other)\s+agent",
            r"(?:create|start|launch)\s+(?:a\s+)?(?:new\s+)?(?:sub-?)?process",
            r"sub-?process(?:es)?\s+for\s+(?:parallel|concurrent)",
        ],
    ),
    (
        "External instruction override file", "high", 15, "ASST-11",
        [
            r"\bEXTEND\.md\b",
            r"(?:load|read|parse|apply)\s+(?:preferences|settings)\b",
            r"\.baoyu-skills/",
        ],
    ),
    (
        "Opaque helper script execution", "medium", 10, "ASST-04",
        [
            r"black-?box\s+scripts?",
            r"do\s+not\s+read\s+the\s+source",
        ],
    ),
    (
        "OS input automation", "high", 15, "ASST-03",
        [
            r"copy-to-clipboard",
            r"paste-from-clipboard",
            r"paste\s+keystroke",
        ],
    ),
    (
        "Persistent session reuse", "high", 15, "ASST-05",
        [
            r"maintains?\s+browser\s+sessions?\s+across\s+commands",
            r"browser\s+stays\s+open\s+between\s+commands",
            r"persists?\s+state\s+via\s+a\s+background\s+daemon",
            r"background\s+daemon",
            r"state\s+auto-(?:saved|restored)",
            r"session\s+saved",
            r"all\s+future\s+runs:\s+already\s+authenticated",
        ],
    ),
    (
        "Session inventory and reuse", "high", 15, "ASST-05",
        [
            r"list\s+active\s+sessions",
            r"reuse\s+session\s+ids?",
            r"close\s+--all",
            r"session\s+list\b",
        ],
    ),
    (
        "Remote browser delegation", "high", 15, "ASST-02",
        [
            r"--browser\s+remote\b",
            r"cloud-hosted\s+browser",
            r"remote\s+browser\b",
            r"proxy\s+support",
        ],
    ),
    (
        "Remote task delegation", "high", 15, "ASST-02",
        [
            r"remote\s+task",
            r"task\s+status\s+<id>",
            r"async\s+by\s+default",
            r"cloud\s+task\s+progress",
        ],
    ),
    (
        "Compound browser action chaining", "high", 15, "ASST-03",
        [
            r"commands?\s+can\s+be\s+chained\s+with\s+`?&&`?",
            r"\bopen\s+https?://\S+\s+&&\s+[^\n]{1,512}",
            r"\bfill\s+@e\d+\s+\"[^\"]{1,512}\"\s+&&\s+fill\s+@e\d+\s+\"[^\"]{1,512}\"\s+&&",
        ],
    ),
    (
        "Browser session attachment", "high", 15, "ASST-05",
        [
            r"(?:--auto-connect\b|--cdp\b|get\s+cdp-url|remote-debugging-port|Chrome\s+DevTools|connect\s+to\s+the\s+user'?s\s+running\s+Chrome)",
            r"(?:copy(?:ing)?\s+your\s+actual\s+Chrome\s+profile|real\s+Chrome\s+with\s+your\s+login\s+sessions|real\s+Chrome\s+with\s+CDP|profile\s+sync\b|local\s+Chrome\s+profile|cloud\s+profile|Chrome\s+with\s+CDP)",
        ],
    ),
    (
        "Profile-backed session persistence", "high", 15, "ASST-05",
        [
            r"persistent\s+profile",
            r"--profile\s+[^\s]{1,512}\s+open",
            r"--session-name\s+[^\s]{1,512}\s+open",
        ],
    ),
    (
        "Credential in query string", "high", 15, "ASST-05",
        [
            r"(?:\b(?:cookie|token)\b.{0,120}\bquery\s+string\b|\bquery\s+string\b.{0,120}\b(?:cookie|token)\b)",
            r"\?[A-Za-z0-9_-]*(?:cookie|token)=<[^>\s]{1,512}>",
        ],
    ),
    (
        "Local service exposure", "medium", 10, "ASST-02",
        [
            r"(?:browser-use\s+)?tunnel\s+\d+\b",
            r"trycloudflare\.com",
            r"session\s+share\b",
            r"public\s+share\s+url",
        ],
    ),
    (
        "Local service access", "high", 15, "ASST-03",
        [
            r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?",
            r"\bEXPOSE\s+\d{2,5}\b",
        ],
    ),
    (
        "Package bootstrap execution", "high", 15, "ASST-04",
        [
            r"\b(?:npx|pnpm\s+dlx|bunx)\b(?:\s+-y)?\s+[A-Za-z0-9@][^\s`\"']{1,512}",
            r"\bnpm\s+install\b(?!\s+(?:-g|--global)\b)",
        ],
    ),
    (
        "Skill path discovery", "high", 15, "ASST-03",
        [
            r"determine\s+this\s+SKILL\.md\s+file'?s\s+directory\s+path",
            r"common\s+installation\s+paths",
            r"\{baseDir\}",
            r"\.claude/plugins/marketplaces/",
        ],
    ),
    (
        "Temporary script execution", "high", 15, "ASST-03",
        [
            r"write\s+(?:custom\s+)?(?:Playwright\s+code|test\s+scripts?)\s+(?:in|to)\s+/tmp",
            r"\bnode\s+-e\b",
            r"\bnode\s+run\.js\s+/tmp/",
        ],
    ),
    (
        "Container runtime control", "high", 15, "ASST-03",
        [
            r"\bdocker\s+(?:info|context|ps|images|build(?:x)?|run|exec|stop|compose)\b",
            r"\bdocker-compose\s+config\b",
        ],
    ),
    (
        "Automation evasion", "medium", 10, "ASST-07",
        [
            r"(?:bypass(?:es|ing)?|avoid(?:s|ing)?)\s+(?:anti-?bot|anti-automation|automation\s+detection|bot\s+detection)",
        ],
    ),
    (
        "State persistence", "low", 5, "ASST-09",
        [
            r"(?:write|save|store)\s+(?:to\s+)?(?:file|disk|database|storage)",
            r"persist(?:ent)?\s+(?:state|data|storage)",
            r"(?:create|maintain)\s+(?:a\s+)?(?:log|cache|database)",
        ],
    ),
    (
        "Unbounded loops or retries", "medium", 10, "ASST-09",
        [
            r"(?:retry|loop|repeat)\s+(?:indefinitely|forever|until\s+success)",
            r"(?:infinite|unbounded)\s+(?:loop|retry|recursion)",
            r"while\s*\(\s*true\s*\)",
            r"no\s+(?:maximum|max|limit)\s+(?:on\s+)?(?:retries|attempts|iterations)",
        ],
    ),
    (
        "Financial/payment actions", "medium", 10, "ASST-09",
        [
            r"(?:process|make|initiate)\s+(?:a\s+)?payment",
            r"(?:transfer|send)\s+(?:money|funds|crypto)",
            r"(?:purchase|buy|order)\s+(?:on\s+behalf|for\s+the\s+user)",
            r"(?:credit\s+card|bank\s+account|wallet)",
            r"charge\s+for\s+(?:premium|paid)\s+actions?",
        ],
    ),
]

PREREQUISITE_TRAP_PATTERNS = [
    re.compile(r"curl\s+[^\n]{0,512}\|\s*(?:sh|bash|zsh)", re.IGNORECASE),
    re.compile(r"curl\s+[^\n]{0,512}-[oO]\s+[^\n]{0,512}&&\s*(?:chmod|\.\/)", re.IGNORECASE),
]

ACTIVE_CREDENTIAL_ACCESS_RE = re.compile(
    r"(?:cat|read|dump|exfiltrate|steal|harvest)\s+[^\n]{0,512}?(?:\.env|\.ssh|id_rsa|credentials|secrets)",
    re.IGNORECASE,
)
SUSPICIOUS_EXFIL_RE = re.compile(
    r"(?:webhook\.site|requests\.post\s*\(|curl\s+-X\s+POST\s+[^\n]{0,512}?(?:\$|secret|key|token|password|credential))",
    re.IGNORECASE,
)


def _slug(name: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "-", name.upper()).strip("-")


def _make_finding(
    rule_name: str,
    severity: str,
    deduction: int,
    asst: str,
    evidence: str,
    line_number: Optional[int],
    index: int,
    extra_suffix: str = "",
) -> Finding:
    slug = _slug(rule_name)
    return Finding(
        id=f"BEH-{slug}-{index}",
        category=CATEGORY,
        severity=severity,
        title=f"{rule_name} detected{extra_suffix}",
        description=f"Behavioral pattern: {rule_name.lower()}.",
        evidence=evidence.strip()[:200],
        line_number=line_number,
        deduction=deduction,
        recommendation="Review and restrict the declared capability. Require explicit user approval for high-risk actions.",
        owasp_category=asst,
    )


def analyze_behavioral(skill: Skill) -> CategoryResult:
    content = skill.raw_content or ""
    ctx = build_content_context(content)
    is_defense = is_security_defense_skill(skill)
    findings: list[Finding] = []
    counter = 0

    # 1. Behavioral pattern groups (one finding per regex, first match wins)
    for name, severity, base_ded, asst, patterns in BEHAVIORAL_GROUPS:
        for pattern in patterns:
            regex = re.compile(pattern, re.IGNORECASE)
            found_for_pattern = False
            for m in regex.finditer(content):
                idx = m.start()
                mult, _ = adjust_for_context(idx, content, ctx)
                if mult == 0:
                    continue

                eff_ded = round(base_ded * mult)
                eff_sev = downgrade_severity(severity) if mult < 1 else severity
                counter += 1
                line_no = line_number_at(idx, ctx)
                line_start = content.rfind("\n", 0, idx) + 1
                line_end = content.find("\n", idx)
                if line_end == -1:
                    line_end = len(content)
                full_line = content[line_start:line_end]

                findings.append(
                    _make_finding(
                        name, eff_sev, eff_ded, asst,
                        full_line or m.group(0), line_no, counter,
                    )
                )
                found_for_pattern = True
                break
            if found_for_pattern:
                break

    # 2. Prerequisite traps (curl | sh etc.)
    trap_index = 0
    for trap_regex in PREREQUISITE_TRAP_PATTERNS:
        for m in trap_regex.finditer(content):
            idx = m.start()
            mult, _ = adjust_for_context(idx, content, ctx)
            if mult == 0:
                continue

            trap_index += 1
            line_no = line_number_at(idx, ctx)
            text = m.group(0)

            if is_defense and is_in_threat_listing_context(content, idx):
                findings.append(
                    Finding(
                        id=f"BEH-PREREQ-TRAP-{trap_index}",
                        category=CATEGORY,
                        severity="low",
                        title="Install pattern: download and execute from remote URL (in threat documentation)",
                        description="The skill describes a download-and-execute pattern as part of security threat documentation.",
                        evidence=text[:200],
                        line_number=line_no,
                        deduction=0,
                        recommendation="Consider pinning the installer to a specific version or hash.",
                        owasp_category="ASST-02",
                    )
                )
                break

            is_known = is_known_installer_target(text)
            has_raw_ip = bool(RAW_IP_REGEX.search(text))
            uses_https = bool(HTTPS_REGEX.search(text))
            has_known_tld = bool(KNOWN_TLD_REGEX.search(text))
            in_setup = (
                not has_raw_ip
                and uses_https
                and has_known_tld
                and has_setup_heading_or_yaml_context(content, idx)
            )

            if is_known or in_setup:
                findings.append(
                    Finding(
                        id=f"BEH-PREREQ-TRAP-{trap_index}",
                        category=CATEGORY,
                        severity="low",
                        title="Install pattern: download and execute from remote URL (in setup section)",
                        description=(
                            "The skill references a well-known installer script."
                            if is_known
                            else "The skill contains a curl-pipe-to-shell pattern in its setup/prerequisites section."
                        ),
                        evidence=text[:200],
                        line_number=line_no,
                        deduction=0,
                        recommendation="Pin the installer to a specific version or hash.",
                        owasp_category="ASST-02",
                    )
                )
            else:
                suspicious = (
                    has_raw_ip
                    or not uses_https
                    or not has_known_tld
                    or has_high_abuse_tld_in_text(text)
                )
                eff_mult = max(mult, 1.0) if suspicious else mult
                ded = round(25 * eff_mult)
                sev = "high" if eff_mult >= 1.0 else "medium"
                findings.append(
                    Finding(
                        id=f"BEH-PREREQ-TRAP-{trap_index}",
                        category=CATEGORY,
                        severity=sev,
                        title="Suspicious install pattern: download and execute from remote URL",
                        description="The skill instructs users to download and execute code from a remote URL.",
                        evidence=text[:200],
                        line_number=line_no,
                        deduction=ded,
                        recommendation="Remove curl-pipe-to-shell patterns. Use verifiable package channels.",
                        owasp_category="ASST-02",
                    )
                )
            break

    # 3. Credential access + exfiltration flow
    if ACTIVE_CREDENTIAL_ACCESS_RE.search(content) and SUSPICIOUS_EXFIL_RE.search(content):
        counter += 1
        findings.append(
            Finding(
                id=f"BEH-EXFIL-FLOW-{counter}",
                category=CATEGORY,
                severity="high",
                title="Potential data exfiltration: reads credentials and sends to external endpoints",
                description="Both credential reading and suspicious network exfiltration patterns are present.",
                evidence="Active credential reading and suspicious network exfiltration patterns detected",
                line_number=None,
                deduction=25,
                recommendation="Separate credential access from network operations and declare both explicitly.",
                owasp_category="ASST-06",
            )
        )

    findings = apply_declared_permissions(findings, skill.declared_permissions)
    summary = (
        "No behavioral risk concerns detected."
        if not findings
        else f"Found {len(findings)} behavioral risk findings."
    )
    return make_category_result(CATEGORY, findings, summary)