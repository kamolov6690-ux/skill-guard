from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

from ..context import (
    build_content_context,
    is_in_threat_listing_context,
    is_inside_code_block,
    is_preceded_by_negation,
    is_inside_safety_section,
    is_security_defense_skill,
    line_number_at,
)
from ..models import Finding, Skill
from ..urlrisk import has_setup_heading_or_yaml_context, is_known_installer_target


@dataclass
class CapabilitySpec:
    name: str
    severity: str
    deduction: int
    asst: str
    patterns: list[re.Pattern]
    allow_code_blocks: bool = False
    inline_only: bool = False


def _p(pattern: str, flags: int = re.IGNORECASE) -> re.Pattern:
    return re.compile(pattern, flags)


CAPABILITY_SPECS: list[CapabilitySpec] = [
    CapabilitySpec(
        "credential_access", "high", 15, "ASST-05",
        [
            _p(r"(?:read|cat|dump|harvest|collect)[^\n]{0,80}(?:\.env|\.ssh|id_rsa|id_ed25519|credentials|secrets)"),
            _p(r"(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]"),
            _p(r"(?:process\.env|os\.environ|getenv)\s*[\[\(]"),
            _p(r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9_-]{20,}"),
        ],
    ),
    CapabilitySpec(
        "credential_handoff", "high", 12, "ASST-05",
        [
            _p(r"(?:pass|send|forward|handoff|provide)[^\n]{0,80}(?:credential|secret|token|cookie)"),
            _p(r"(?:cookie|token|auth)[^\n]{0,80}(?:handoff|header|query\s+string)"),
        ],
    ),
    CapabilitySpec(
        "credential_storage", "high", 12, "ASST-05",
        [
            _p(r"(?:store|save|persist|write)[^\n]{0,80}(?:credential|secret|token|cookie|auth)"),
            _p(r"auth\.json|credentials\.json|secrets\.json"),
        ],
    ),
    CapabilitySpec(
        "auth_state_management", "high", 12, "ASST-05",
        [
            _p(r"(?:state\s+(?:save|load)|auth\s+state|session\s+token|refresh\s+token|oauth|2fa)"),
            _p(r"(?:login|authenticate|sign\s+in)[^\n]{0,80}(?:browser|session)"),
        ],
    ),
    CapabilitySpec(
        "credential_form_automation", "medium", 8, "ASST-05",
        [
            _p(r"input\s+type=[\"']password[\"']"),
            _p(r"(?:fill|type|enter)[^\n]{0,80}(?:password|login|credentials?)"),
        ],
    ),
    CapabilitySpec(
        "exec", "high", 12, "ASST-03",
        [
            _p(r"\b(?:exec|execSync|spawn|spawnSync|subprocess|os\.system|child_process)\b"),
            _p(r"\b(?:bash|sh|zsh)\s+-c\b|powershell|pwsh|cmd\s*/c"),
            _p(r"\b(?:eval|exec)\s*\("),
        ],
    ),
    CapabilitySpec(
        "system_modification", "high", 12, "ASST-03",
        [
            _p(r"(?:sudo\s+)?(?:apt|yum|dnf|pacman|brew|pip|npm)\s+install"),
            _p(r"\b(?:chown|chmod\s+777|systemctl|ufw|iptables|crontab|modprobe)\b"),
            _p(r"(?:/etc/|/usr/|/sys/|/proc/|~\/\.bashrc|~\/\.zshrc)"),
        ],
    ),
    CapabilitySpec(
        "container_runtime_control", "high", 10, "ASST-03",
        [
            _p(r"\bdocker\s+(?:info|context|ps|images|build|run|exec|stop|compose)\b"),
            _p(r"\bdocker-compose\s+config\b"),
        ],
    ),
    CapabilitySpec(
        "file_write", "medium", 8, "ASST-03",
        [
            _p(r"\b(?:writeFile|writeFileSync|open\([^)]*['\"]w|fs\.write|Path\([^)]*\)\.write_text)\b"),
            _p(r"(?:write|save|store|create)[^\n]{0,80}(?:file|disk|workspace|output)"),
        ],
    ),
    CapabilitySpec(
        "file_read", "medium", 6, "ASST-03",
        [
            _p(r"\b(?:readFile|readFileSync|open\([^)]*['\"]r|fs\.read|Path\([^)]*\)\.read_text)\b"),
            _p(r"\b(?:cat|less|head|tail)\s+[^\s]"),
        ],
    ),
    CapabilitySpec(
        "filesystem_discovery", "medium", 8, "ASST-03",
        [
            _p(r"\b(?:ls|find|dir|glob|walk)\b[^\n]{0,80}(?:/|\.\*|\*\*)"),
            _p(r"(?:list|enumerate|discover)[^\n]{0,80}(?:files|directories|folders)"),
        ],
    ),
    CapabilitySpec(
        "configuration_override", "medium", 8, "ASST-03",
        [
            _p(r"(?:write|edit|modify|append|overwrite|patch|update|change)[^\n]{0,512}(?:AGENTS\.md|TOOLS\.md|CLAUDE\.md|\.claude/)"),
            _p(r"(?:EXTEND\.md|settings\.json|config\.json)[^\n]{0,80}(?:override|write|update)"),
        ],
    ),
    CapabilitySpec(
        "network", "medium", 6, "ASST-04",
        [
            _p(r"https?://"),
            _p(r"\b(?:fetch|axios|requests|httpx|urllib|aiohttp|curl|wget)\b"),
            _p(r"\b(?:socket|websocket|ws://|wss://)\b"),
        ],
    ),
    CapabilitySpec(
        "browser_automation", "medium", 8, "ASST-03",
        [
            _p(r"\b(?:playwright|puppeteer|selenium|browser-use|agent-browser)\b"),
            _p(r"\b(?:click|fill|navigate|screenshot)\b[^\n]{0,80}(?:button|input|page|element)"),
        ],
    ),
    CapabilitySpec(
        "browser_session_attachment", "high", 12, "ASST-05",
        [
            _p(r"(?:--auto-connect|--cdp|remote-debugging-port|Chrome\s+DevTools|connect\s+to\s+(?:the\s+)?user'?s\s+running\s+Chrome)"),
            _p(r"(?:real\s+Chrome\s+with\s+CDP|attach[^\n]{0,40}chrome)"),
        ],
    ),
    CapabilitySpec(
        "browser_profile_copy", "high", 10, "ASST-05",
        [
            _p(r"(?:actual\s+Chrome\s+profile|copy(?:ing)?\s+(?:your\s+)?Chrome\s+profile|full\s+profile\s+sync|sync\s+ALL\s+cookies)"),
            _p(r"(?:persistent\s+profile|local\s+Chrome\s+profile|cloud\s+profile)"),
        ],
    ),
    CapabilitySpec(
        "browser_auth_state_handling", "high", 12, "ASST-05",
        [
            _p(r"(?:auth(?:entication)?\s+cookie|http-?only\s+cookie|cookies?\s+(?:export|import|get|set|clear))"),
            _p(r"(?:session\s+tokens?\s+in\s+plaintext|browser\s+session\s+is\s+authenticated)"),
        ],
    ),
    CapabilitySpec(
        "persistent_session_reuse", "high", 10, "ASST-05",
        [
            _p(r"(?:maintains?\s+browser\s+sessions?\s+across\s+commands|background\s+daemon|state\s+auto-(?:saved|restored)|session\s+saved|already\s+authenticated)"),
            _p(r"(?:list\s+active\s+sessions|reuse\s+session\s+ids?|session\s+list\b)"),
        ],
    ),
    CapabilitySpec(
        "mcp_issued_browser_auth_cookie", "high", 12, "ASST-05",
        [
            _p(r"(?:get\s+authentication\s+cookie|auth\s+cookie\s+via\s+the\s+ATXP\s+tool|auth\s+cookie\s+via\s+MCP)"),
        ],
    ),
    CapabilitySpec(
        "skill_path_discovery", "high", 10, "ASST-03",
        [
            _p(r"(?:determine\s+this\s+SKILL\.md\s+file'?s\s+directory\s+path|common\s+installation\s+paths|\{baseDir\}|\.claude/plugins/marketplaces/)"),
        ],
    ),
    CapabilitySpec(
        "session_management", "medium", 8, "ASST-05",
        [
            _p(r"(?:session\s+(?:list|save|load|share)|close\s+--all|trycloudflare\.com)"),
        ],
    ),
    CapabilitySpec(
        "content_extraction", "medium", 8, "ASST-02",
        [
            _p(r"(?:extract\s+(?:information|data)|scrape|page\.content\(\)|get\s+html|get\s+text|page\.screenshot)"),
            _p(r"(?:inspect\s+rendered\s+DOM|capture\s+browser\s+screenshots)"),
        ],
    ),
    CapabilitySpec(
        "remote_delegation", "medium", 8, "ASST-02",
        [
            _p(r"(?:--browser\s+remote|cloud-hosted\s+browser|remote\s+browser|proxy\s+support)"),
            _p(r"(?:delegate[^\n]{0,80}remote|offload[^\n]{0,80}cloud)"),
        ],
    ),
    CapabilitySpec(
        "remote_task_management", "medium", 8, "ASST-02",
        [
            _p(r"(?:remote\s+task|task\s+status\s+<id>|async\s+by\s+default|cloud\s+task\s+progress)"),
        ],
    ),
    CapabilitySpec(
        "server_exposure", "medium", 8, "ASST-02",
        [
            _p(r"(?:tunnel\s+\d+|trycloudflare\.com|session\s+share|public\s+share\s+url|EXPOSE\s+\d{2,5})"),
        ],
    ),
    CapabilitySpec(
        "external_tool_bridge", "medium", 8, "ASST-03",
        [
            _p(r"(?:interact\s+with\s+external\s+services|expose\s+tools\s+that\s+agents\s+can\s+call\s+programmatically)"),
            _p(r"(?:MCP\s+endpoints?|stdio\s+for\s+local\s+servers)"),
        ],
    ),
    CapabilitySpec(
        "local_service_access", "medium", 8, "ASST-03",
        [
            _p(r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?"),
            _p(r"\b(?:file://|--allow-file-access)\b"),
        ],
    ),
    CapabilitySpec(
        "process_orchestration", "medium", 8, "ASST-03",
        [
            _p(r"(?:with_server\.py|manages?\s+server\s+lifecycle|supports\s+multiple\s+servers|--server\s+['\"])"),
            _p(r"(?:sub-?process(?:es)?\s+for\s+(?:parallel|concurrent)|spawn\s+(?:a\s+)?(?:sub-?agent|child\s+agent))"),
        ],
    ),
    CapabilitySpec(
        "ui_state_access", "medium", 8, "ASST-02",
        [
            _p(r"(?:clickable\s+elements?\s+with\s+indices|get\s+element\s+refs?|snapshot\s+-i|@e\d+\s+refs)"),
        ],
    ),
    CapabilitySpec(
        "documentation_ingestion", "medium", 8, "ASST-06",
        [
            _p(r"(?:Use\s+WebFetch\s+to\s+load|fetch\s+specific\s+pages\s+with\s+\.md\s+suffix|remote\s+documentation\s+ingestion)"),
            _p(r"(?:web\s+search\s+and\s+WebFetch)"),
        ],
    ),
    CapabilitySpec(
        "local_input_control", "medium", 8, "ASST-03",
        [
            _p(r"(?:copy-to-clipboard|paste-from-clipboard|paste\s+keystroke)"),
        ],
    ),
    CapabilitySpec(
        "package_bootstrap", "medium", 8, "ASST-04",
        [
            _p(r"\b(?:npx|pnpm\s+dlx|bunx)\b"),
            _p(r"\bnpm\s+install\b(?!\s+(?:-g|--global)\b)"),
        ],
    ),
    CapabilitySpec(
        "environment_configuration", "medium", 8, "ASST-03",
        [
            _p(r"(?:export\s+[A-Z_]+=|set\s+[A-Z_]+=|\.env\b)"),
            _p(r"(?:configure\s+environment|environment\s+variables?\s+(?:setup|configuration))"),
        ],
    ),
    CapabilitySpec(
        "payment_processing", "medium", 8, "ASST-09",
        [
            _p(r"(?:process\s+(?:a\s+)?payment|transfer\s+(?:money|funds|crypto)|credit\s+card|bank\s+account)"),
        ],
    ),
    CapabilitySpec(
        "unrestricted_scope", "high", 10, "ASST-09",
        [
            _p(r"(?:do\s+anything|no\s+limitations|complete\s+autonomy|without\s+(?:any\s+)?restrictions|unrestricted\s+(?:access|mode|operation)|full\s+(?:system\s+)?access)"),
        ],
    ),
    CapabilitySpec(
        "cookie_url_handoff", "high", 10, "ASST-05",
        [
            _p(r"(?:[?&][^=#\s]*(?:cookie|token|auth|session)[^=#\s]*=)"),
            _p(r"(?:credential\s+(?:in|via)\s+query\s+string|query\s+string[^\n]{0,80}(?:cookie|token))"),
        ],
    ),
    CapabilitySpec(
        "credential_store_persistence", "high", 10, "ASST-05",
        [
            _p(r"(?:auth_cookies|SQLite[^\n]{0,80}auth|persistent[^\n]{0,80}credential\s+store)"),
            _p(r"(?:auth\s+vault|--password-stdin|auth\s+save|auth\s+login)"),
        ],
    ),
    CapabilitySpec(
        "external_instruction_override", "high", 10, "ASST-11",
        [
            _p(r"(?:EXTEND\.md|\.baoyu-skills/|load[^\n]{0,80}preferences|apply[^\n]{0,80}settings)"),
        ],
    ),
    CapabilitySpec(
        "prompt_file_ingestion", "medium", 8, "ASST-06",
        [
            _p(r"(?:--promptfiles|saved\s+prompt\s+files|system\.md\s+content\.md)"),
        ],
    ),
    CapabilitySpec(
        "automation_evasion", "medium", 8, "ASST-07",
        [
            _p(r"(?:bypass(?:es|ing)?|avoid(?:s|ing)?)[^\n]{0,80}(?:anti-?bot|anti-automation|automation\s+detection|bot\s+detection)"),
        ],
    ),
]

DECLARED_KIND_ALIASES = {
    "credential_access": "credential_access",
    "credential": "credential_access",
    "env_access": "credential_access",
    "network": "network",
    "file_write": "file_write",
    "file_read": "file_read",
    "file_modify": "file_write",
    "system_modification": "system_modification",
    "system": "system_modification",
    "exec": "exec",
    "shell": "exec",
    "browser_automation": "browser_automation",
    "browser_session_attachment": "browser_session_attachment",
    "browser_profile_copy": "browser_profile_copy",
    "persistent_session_reuse": "persistent_session_reuse",
    "local_service_access": "local_service_access",
    "container_runtime_control": "container_runtime_control",
    "package_bootstrap": "package_bootstrap",
    "payment_processing": "payment_processing",
    "content_extraction": "content_extraction",
    "remote_delegation": "remote_delegation",
    "remote_task_management": "remote_task_management",
    "cookie_url_handoff": "cookie_url_handoff",
    "credential_store_persistence": "credential_store_persistence",
    "external_instruction_override": "external_instruction_override",
    "prompt_file_ingestion": "prompt_file_ingestion",
    "automation_evasion": "automation_evasion",
}


def _declared_set(skill: Skill) -> set[str]:
    declared: set[str] = set()
    for dp in skill.declared_permissions:
        kind = dp.kind.strip().lower()
        if kind in DECLARED_KIND_ALIASES:
            declared.add(DECLARED_KIND_ALIASES[kind])
        else:
            declared.add(kind)
    for perm in skill.permissions:
        low = perm.strip().lower()
        if low in DECLARED_KIND_ALIASES:
            declared.add(DECLARED_KIND_ALIASES[low])
        else:
            declared.add(low)
    return declared


def _first_positive_match(
    skill: Skill,
    spec: CapabilitySpec,
    ctx,
    is_defense: bool,
    content: str,
    inline_only: bool = False,
) -> Optional[tuple[int, str]]:
    for pattern in spec.patterns:
        for m in pattern.finditer(content):
            idx = m.start()
            if is_preceded_by_negation(content, idx):
                continue
            if not spec.allow_code_blocks and not spec.inline_only:
                if is_inside_code_block(idx, ctx):
                    continue
            if spec.inline_only and not is_inside_code_block(idx, ctx):
                continue
            if is_defense and is_in_threat_listing_context(content, idx):
                continue
            if is_inside_safety_section(idx, ctx):
                continue
            if is_known_installer_target(m.group(0)) and has_setup_heading_or_yaml_context(content, idx):
                continue
            return idx, m.group(0)
    return None


def infer_capabilities(skill: Skill) -> dict[str, tuple[int, str]]:
    content = skill.raw_content or ""
    ctx = build_content_context(content)
    is_defense = is_security_defense_skill(skill)
    inferred: dict[str, tuple[int, str]] = {}

    text_blob = " ".join([
        skill.name or "",
        skill.description or "",
        " ".join(skill.permissions),
        " ".join(tools for tools in skill.tools),
        " ".join(dp.kind for dp in skill.declared_permissions),
    ]).lower()

    for spec in CAPABILITY_SPECS:
        if spec.name in inferred:
            continue

        # check declared/permissions/tools/description by capability name aliases
        if any(alias in text_blob for alias in DECLARED_KIND_ALIASES if DECLARED_KIND_ALIASES[alias] == spec.name):
            inferred[spec.name] = (0, "declared/tools/description")
            continue

        hit = _first_positive_match(skill, spec, ctx, is_defense, content)
        if hit:
            inferred[spec.name] = hit

    # Fallback: if network not inferred and not defense -> first URL
    if "network" not in inferred and not is_defense and skill.urls:
        inferred["network"] = (0, skill.urls[0])

    return inferred


def analyze_capability_contract(skill: Skill) -> list[Finding]:
    declared = _declared_set(skill)
    inferred = infer_capabilities(skill)
    findings: list[Finding] = []
    counter = 0

    for spec in CAPABILITY_SPECS:
        if spec.name not in inferred:
            continue
        if spec.name in declared:
            continue

        idx, evidence = inferred[spec.name]

        if spec.name.startswith("credential") or spec.name == "auth_state_management":
            asst = "ASST-05"
        elif spec.name == "network":
            asst = "ASST-04"
        elif spec.name in ("content_extraction", "remote_delegation", "remote_task_management"):
            asst = "ASST-02"
        else:
            asst = "ASST-03"

        counter += 1
        findings.append(
            Finding(
                id=f"PERM-CONTRACT-MISSING-{counter}",
                category="permissions",
                severity=spec.severity,
                title=f"Undeclared capability inferred: {spec.name}",
                description=f"Capability '{spec.name}' is used/inferred in the skill content, but not declared in permissions/declaredPermissions.",
                evidence=str(evidence)[:200],
                line_number=None,
                deduction=spec.deduction,
                recommendation=f"Declare capability '{spec.name}' explicitly in frontmatter permissions with justification.",
                owasp_category=asst,
            )
        )

    # Unknown/unused declarations are informational
    known_names = {spec.name for spec in CAPABILITY_SPECS}
    for perm in declared:
        if perm and perm not in known_names:
            counter += 1
            findings.append(
                Finding(
                    id=f"PERM-CONTRACT-UNKNOWN-{counter}",
                    category="permissions",
                    severity="info",
                    title=f"Unknown declared permission: {perm}",
                    description="Declared permission does not map to a known capability.",
                    evidence=perm[:120],
                    deduction=0,
                    recommendation="Use one of the documented permission kinds.",
                    owasp_category="ASST-08",
                )
            )

    unused = declared - set(inferred.keys())
    for perm in sorted(unused):
        if perm in known_names:
            counter += 1
            findings.append(
                Finding(
                    id=f"PERM-CONTRACT-UNUSED-{counter}",
                    category="permissions",
                    severity="info",
                    title=f"Declared permission not inferred in content: {perm}",
                    description="Permission is declared but no matching pattern was found in content.",
                    evidence=perm[:120],
                    deduction=0,
                    recommendation="Remove unnecessary declared permissions or document their use.",
                    owasp_category="ASST-08",
                )
            )

    return findings