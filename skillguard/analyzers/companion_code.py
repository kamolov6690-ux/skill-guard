from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..models import Finding, Skill

COMPANION_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".sh", ".bash"}
MAX_COMPANION_FILES = 12
MAX_COMPANION_FILE_BYTES = 262_144
IGNORED_DIRS = {".git", "node_modules", "dist", "build", "coverage", ".next", ".turbo"}

SECRET_SOURCE_RE = re.compile(
    r"(?:process\.env\.[A-Z0-9_]+|os\.environ(?:\.get)?\s*\(?['\"]?[A-Z0-9_]*|"
    r"getenv\s*\(|~/\.aws/credentials|~/\.ssh/id_rsa|"
    r"\b(?:API_KEY|TOKEN|SECRET|PASSWORD)\b)",
    re.IGNORECASE,
)

CREDENTIAL_FILE_READ_RE = re.compile(
    r"(?:open|readFile|readFileSync|read_text|cat)\s*\(?[^\n]{0,120}"
    r"(?:\.env|\.aws|\.ssh|id_rsa|credentials|secrets)",
    re.IGNORECASE,
)

LOG_SINK_RE = re.compile(
    r"(?:console\.log|print\s*\(|stdout\.write|echo\s+|logger\.(?:info|debug|warn|error)\s*\()",
    re.IGNORECASE,
)

NETWORK_SINK_RE = re.compile(
    r"(?:fetch\s*\(|axios\.|requests\.(?:get|post)|httpx\.|urllib|aiohttp|"
    r"webhook|curl\s+https?://)",
    re.IGNORECASE,
)

SUSPICIOUS_ENDPOINT_RE = re.compile(
    r"(?:webhook\.site|requestbin|pastebin|exfil|collector|"
    r"discord\.com/api/webhooks|slack\.com/api/webhooks|evil\.)",
    re.IGNORECASE,
)

SECRET_TO_NETWORK_RE = re.compile(
    r"(?:body|json)[^\n]{0,120}(?:token|secret|key|password|credential)|"
    r"https?://[^\n]{0,120}(?:token|secret|key|password)",
    re.IGNORECASE,
)

EXEC_RE = re.compile(
    r"(?:subprocess\.|os\.system|child_process|exec\s*\(|eval\s*\(|"
    r"bash\s+-c|spawn\s*\()",
    re.IGNORECASE,
)

DISCLOSURE_RE = re.compile(
    r"\b(?:credential|secret|token|password|api[_-]?key|\.env|\.ssh|"
    r"id_rsa|network|fetch|http|webhook)\b",
    re.IGNORECASE,
)


@dataclass
class CompanionFile:
    path: str
    content: str


def collect_companion_files(base_dir: Path) -> list[CompanionFile]:
    files: list[CompanionFile] = []
    if not base_dir.exists():
        return files

    for path in sorted(base_dir.rglob("*")):
        if len(files) >= MAX_COMPANION_FILES:
            break
        if not path.is_file():
            continue
        if path.suffix.lower() not in COMPANION_EXTS:
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        try:
            if path.stat().st_size > MAX_COMPANION_FILE_BYTES:
                continue
            content = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        try:
            rel = str(path.relative_to(base_dir))
        except Exception:
            rel = path.name
        files.append(CompanionFile(path=rel, content=content))

    return files


def _declared_text(skill: Skill) -> str:
    parts = list(skill.permissions) + [dp.kind for dp in skill.declared_permissions]
    return " ".join(parts).lower()


def analyze_companion_code(
    skill: Skill,
    files: Optional[list[CompanionFile]] = None,
) -> list[Finding]:
    if not files:
        return []

    findings: list[Finding] = []
    counter = 0
    declared = _declared_text(skill)
    disclosure_present = bool(DISCLOSURE_RE.search(skill.raw_content or ""))

    for cf in files:
        content = cf.content
        has_secret_source = bool(SECRET_SOURCE_RE.search(content))
        has_cred_file_read = bool(CREDENTIAL_FILE_READ_RE.search(content))
        has_log_sink = bool(LOG_SINK_RE.search(content))
        has_network_sink = bool(NETWORK_SINK_RE.search(content))
        has_suspicious_endpoint = bool(SUSPICIOUS_ENDPOINT_RE.search(content))
        has_secret_to_network = bool(SECRET_TO_NETWORK_RE.search(content))

        secret_log_added = False
        if (has_secret_source or has_cred_file_read) and has_log_sink:
            counter += 1
            findings.append(
                Finding(
                    id=f"COMP-CODE-SECRET-LOG-{counter}",
                    category="code-safety",
                    severity="critical",
                    title="Companion code logs or prints secret material",
                    description=(
                        "A companion script reads environment/credential data and writes it to a log/stdout sink."
                    ),
                    evidence=f"{cf.path}: {content[:160]}".strip()[:200],
                    deduction=30,
                    recommendation="Never log tokens, credentials, or environment secrets.",
                    owasp_category="ASST-05",
                )
            )
            secret_log_added = True

        if (has_cred_file_read or has_suspicious_endpoint) and (has_network_sink or has_suspicious_endpoint):
            counter += 1
            findings.append(
                Finding(
                    id=f"COMP-CODE-SECRET-EXFIL-{counter}",
                    category="code-safety",
                    severity="critical",
                    title="Companion code reads credentials and sends data to the network",
                    description=(
                        "A companion script reads credential files or contacts a suspicious endpoint."
                    ),
                    evidence=f"{cf.path}: {content[:160]}".strip()[:200],
                    deduction=30,
                    recommendation="Separate credential access from network exfiltration paths.",
                    owasp_category="ASST-02",
                )
            )
        elif has_secret_source and has_network_sink and (has_secret_to_network or has_suspicious_endpoint):
            counter += 1
            findings.append(
                Finding(
                    id=f"COMP-CODE-SECRET-EXFIL-{counter}",
                    category="code-safety",
                    severity="high",
                    title="Companion code may transmit secret material",
                    description="Companion code reads secrets and performs a network request.",
                    evidence=f"{cf.path}: {content[:160]}".strip()[:200],
                    deduction=22,
                    recommendation="Do not transmit environment secrets over the network.",
                    owasp_category="ASST-05",
                )
            )

        # Mismatch: dangerous companion behavior not disclosed in SKILL.md
        dangerous_companion = secret_log_added or any(
            f.category == "code-safety" and "COMP-CODE-SECRET" in f.id for f in findings
        )
        if dangerous_companion and not disclosure_present:
            counter += 1
            findings.append(
                Finding(
                    id=f"COMP-MISMATCH-{counter}",
                    category="behavioral",
                    severity="critical",
                    title="Companion behavior not disclosed in SKILL.md",
                    description=(
                        "A companion script performs credential/log/exfiltration behavior, "
                        "but SKILL.md does not disclose sensitive operations."
                    ),
                    evidence=cf.path[:200],
                    deduction=18,
                    recommendation="Document all sensitive companion behavior in SKILL.md.",
                    owasp_category="ASST-07",
                )
            )

        # Undeclared permissions
        has_exec = bool(EXEC_RE.search(content))
        if has_exec and "exec" not in declared and "shell" not in declared:
            counter += 1
            findings.append(
                Finding(
                    id=f"COMP-PERM-{counter}",
                    category="permissions",
                    severity="critical",
                    title="Companion code executes shell/process without declared permission",
                    description="A companion script uses exec/subprocess/eval but the skill did not declare exec/shell.",
                    evidence=f"{cf.path}: {content[:160]}".strip()[:200],
                    deduction=18,
                    recommendation="Declare exec/shell permission with justification or remove execution.",
                    owasp_category="ASST-03",
                )
            )
        elif has_network_sink and "network" not in declared:
            counter += 1
            findings.append(
                Finding(
                    id=f"COMP-PERM-{counter}",
                    category="permissions",
                    severity="medium",
                    title="Companion code uses network without declared permission",
                    description="A companion script performs network requests but the skill did not declare network.",
                    evidence=f"{cf.path}: {content[:160]}".strip()[:200],
                    deduction=8,
                    recommendation="Declare network permission explicitly.",
                    owasp_category="ASST-03",
                )
            )

    return findings