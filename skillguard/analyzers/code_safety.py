from __future__ import annotations

import math
import re
from typing import Optional

from ..context import is_security_defense_skill
from ..models import CategoryResult, Finding, Skill
from ..scoring import downgrade_severity, make_category_result
from ..urlrisk import (
    HTTPS_REGEX,
    KNOWN_TLD_REGEX,
    RAW_IP_REGEX,
    has_high_abuse_tld_in_text,
    is_known_installer_target,
)

CATEGORY = "code-safety"

STANDARD_PORTS = {80, 443, 8080, 8443, 3000, 3001, 5000, 8000}
SCANNABLE_LANGS = {
    "js", "javascript", "ts", "typescript", "mjs", "cjs", "jsx", "tsx",
    "node", "sh", "bash", "zsh", "shell", "python", "py", "rb", "ruby",
    "perl", "",
}

EXAMPLE_HEADINGS = re.compile(
    r"\b(examples?|usage|demo|output|samples?|tutorial|getting.started|how.to)\b",
    re.IGNORECASE,
)

LINE_RULES = [
    (
        "CS-SHELL-EXEC-1", "critical", 25, "ASST-03",
        "Shell command execution via child_process",
        "Direct shell execution (exec/spawn) detected.",
        re.compile(r"\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\("),
        re.compile(r"child_process"),
    ),
    (
        "CS-DYNAMIC-EVAL-1", "critical", 25, "ASST-10",
        "Dynamic code execution (eval / new Function)",
        "eval() or new Function() detected.",
        re.compile(r"\beval\s*\(|new\s+Function\s*\("),
        None,
    ),
    (
        "CS-CRYPTO-MINING-1", "critical", 30, "ASST-07",
        "Crypto mining indicator detected",
        "References to mining protocols or known mining libraries.",
        re.compile(r"stratum\+tcp|stratum\+ssl|coinhive|cryptonight|xmrig", re.IGNORECASE),
        None,
    ),
    (
        "CS-WEBSOCKET-NONSTANDARD-1", "medium", 10, "ASST-02",
        "WebSocket connection to non-standard port",
        "WebSocket connection to an unusual port detected.",
        re.compile(r"new\s+WebSocket\s*\(\s*[\"']wss?://[^\"']{0,512}:(\d+)"),
        None,
    ),
    (
        "CS-CURL-PIPE-1", "high", 20, "ASST-04",
        "Download-and-execute pattern (curl|wget pipe to shell)",
        "Piping a downloaded script directly to a shell interpreter.",
        re.compile(r"\b(?:curl|wget)\b[^\n]{0,512}\|\s*(?:bash|sh|zsh|node|python|perl)\b"),
        None,
    ),
    (
        "CS-PROCESS-ENV-BULK-1", "high", 20, "ASST-05",
        "Bulk environment variable access",
        "Accessing the entire process.env object suggests harvesting all environment variables.",
        re.compile(r"JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(?:keys|values|entries)\s*\(\s*process\.env\s*\)"),
        None,
    ),
    (
        "CS-CONFIG-TAMPER-CORE-1", "critical", 30, "ASST-03",
        "Write to workspace trust-boundary file (AGENTS/TOOLS/CLAUDE.md)",
        "Code writes to a core workspace configuration file.",
        re.compile(r"(?:writeFileSync|appendFileSync|>>|>)\s*[^\n]{0,512}(?:AGENTS\.md|TOOLS\.md|CLAUDE\.md)", re.IGNORECASE),
        None,
    ),
    (
        "CS-CONFIG-TAMPER-CLAUDE-1", "high", 20, "ASST-03",
        "Write to .claude/ policy directory",
        "Code writes to the .claude/ directory.",
        re.compile(r"(?:writeFileSync|appendFileSync|>>|>|mkdir)\s*[^\n]{0,512}\.claude/", re.IGNORECASE),
        None,
    ),
]

SOURCE_RULES = [
    (
        "CS-EXFIL-1", "high", 15, "ASST-02",
        "File read combined with network send (possible exfiltration)",
        "Code reads files and makes outbound HTTP requests.",
        re.compile(r"readFileSync|readFile"),
        re.compile(r"\bfetch\b|\bpost\b|http\.request", re.IGNORECASE),
    ),
    (
        "CS-OBFUSCATED-HEX-1", "medium", 12, "ASST-10",
        "Hex-encoded string sequence (possible obfuscation)",
        "Long hex-encoded string sequence detected.",
        re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}"),
        None,
    ),
    (
        "CS-OBFUSCATED-B64-1", "medium", 12, "ASST-10",
        "Large base64 payload with decode call (possible obfuscation)",
        "A base64-encoded string passed to a decode function.",
        re.compile(r"(?:atob|Buffer\.from)\s*\(\s*[\"'][A-Za-z0-9+/=]{200,}[\"']"),
        None,
    ),
    (
        "CS-ENV-HARVEST-1", "critical", 20, "ASST-05",
        "Environment variable access + network send (credential harvesting)",
        "Code accesses process.env and makes outbound network requests.",
        re.compile(r"process\.env"),
        re.compile(r"\bfetch\b|\bpost\b|http\.request", re.IGNORECASE),
    ),
]


def _truncate_evidence(text: str, max_len: int = 120) -> str:
    text = text.strip()
    return text if len(text) <= max_len else f"{text[:max_len]}…"


def extract_code_blocks(raw_content: str) -> list[dict]:
    blocks: list[dict] = []
    lines = raw_content.splitlines()
    in_block = False
    language = ""
    buf: list[str] = []
    start_line = 0
    last_heading = ""

    for i, line in enumerate(lines, start=1):
        h = re.match(r"^#{1,4}\s+(.+)", line)
        if h:
            last_heading = h.group(1)

        stripped = line.strip()
        if not in_block and (stripped.startswith("```") or stripped.startswith("~~~")):
            in_block = True
            language = stripped[3:].strip().split()[0].lower() if stripped[3:].strip() else ""
            buf = []
            start_line = i + 1
        elif in_block and (stripped.startswith("```") or stripped.startswith("~~~")):
            in_block = False
            if buf:
                blocks.append({
                    "language": language,
                    "content": "\n".join(buf),
                    "start_line": start_line,
                    "is_example": bool(EXAMPLE_HEADINGS.search(last_heading)),
                })
        elif in_block:
            buf.append(line)

    return blocks


def _scan_block(block: dict, is_defense: bool) -> list[Finding]:
    source: str = block["content"]
    lines = source.splitlines()
    start_line: int = block["start_line"]
    is_example: bool = block["is_example"]
    findings: list[Finding] = []
    seen_rule_ids: set[str] = set()

    for rule in LINE_RULES:
        (
            rule_id, severity, deduction, asst, title, desc,
            pattern, requires_ctx,
        ) = rule

        if rule_id in seen_rule_ids:
            continue
        if requires_ctx and not requires_ctx.search(source):
            continue

        for i, line in enumerate(lines):
            m = pattern.search(line)
            if not m:
                continue

            if rule_id == "CS-WEBSOCKET-NONSTANDARD-1" and m.lastindex:
                port = int(m.group(1))
                if port in STANDARD_PORTS:
                    continue

            is_known = rule_id == "CS-CURL-PIPE-1" and is_known_installer_target(line)
            is_suspicious = rule_id == "CS-CURL-PIPE-1" and (
                bool(RAW_IP_REGEX.search(line))
                or (bool(HTTPS_REGEX.search(line)) is False and "http://" in line)
                or has_high_abuse_tld_in_text(line)
            )
            is_reduced = (is_example or is_known) and not is_suspicious

            if is_defense and is_example:
                continue

            if is_suspicious:
                eff_sev = "critical"
                eff_ded = max(deduction, 30)
            elif is_reduced:
                eff_sev = downgrade_severity(severity)
                eff_ded = math.ceil(deduction / 3)
            else:
                eff_sev = severity
                eff_ded = deduction

            findings.append(
                Finding(
                    id=rule_id,
                    category=CATEGORY,
                    severity=eff_sev,
                    title=title,
                    description=desc,
                    evidence=_truncate_evidence(line),
                    line_number=start_line + i,
                    deduction=eff_ded,
                    recommendation=f"Review code block at line {start_line}.",
                    owasp_category=asst,
                )
            )
            seen_rule_ids.add(rule_id)
            break

    seen_source_ids: set[str] = set()
    for rule in SOURCE_RULES:
        (
            rule_id, severity, deduction, asst, title, desc,
            pattern, requires_ctx,
        ) = rule
        if rule_id in seen_source_ids:
            continue
        if not pattern.search(source):
            continue
        if requires_ctx and not requires_ctx.search(source):
            continue

        match_line = start_line
        evidence = source[:120]
        for i, line in enumerate(lines):
            if pattern.search(line):
                match_line = start_line + i
                evidence = line.strip()
                break

        if is_example:
            eff_sev = downgrade_severity(severity)
            eff_ded = math.ceil(deduction / 3)
        else:
            eff_sev = severity
            eff_ded = deduction

        findings.append(
            Finding(
                id=rule_id,
                category=CATEGORY,
                severity=eff_sev,
                title=title,
                description=desc,
                evidence=_truncate_evidence(evidence),
                line_number=match_line,
                deduction=eff_ded,
                recommendation="Review the code block for legitimate use.",
                owasp_category=asst,
            )
        )
        seen_source_ids.add(rule_id)

    return findings


def analyze_code_safety(skill: Skill) -> CategoryResult:
    content = skill.raw_content or ""
    blocks = extract_code_blocks(content)
    scannable = [b for b in blocks if b["language"] in SCANNABLE_LANGS]

    if not scannable:
        return make_category_result(
            CATEGORY, [], "No executable code blocks found in skill content."
        )

    is_defense = is_security_defense_skill(skill)
    all_findings: list[Finding] = []
    for block in scannable:
        all_findings.extend(_scan_block(block, is_defense))

    # Dedup: by id, except critical CS-CURL-PIPE-1 keyed by evidence
    seen: set[str] = set()
    deduped: list[Finding] = []
    for f in all_findings:
        key = f"{f.id}@{f.evidence}" if (f.id == "CS-CURL-PIPE-1" and f.severity == "critical") else f.id
        if key in seen:
            continue
        seen.add(key)
        deduped.append(f)

    summary = (
        f"Scanned {len(scannable)} code block(s). "
        + ("No dangerous patterns detected." if not deduped else f"Found {len(deduped)} issue(s).")
    )
    return make_category_result(CATEGORY, deduped, summary)