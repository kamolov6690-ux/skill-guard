from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from typing import Optional

from .models import DeclaredPermission, Finding, Skill

# ---------- Контекст документа (code blocks, safety sections, offsets) ----------

@dataclass
class Span:
    start: int
    end: int


@dataclass
class ContentContext:
    code_blocks: list[Span] = field(default_factory=list)
    safety_ranges: list[Span] = field(default_factory=list)
    line_offsets: list[int] = field(default_factory=list)


FENCE_REGEX = re.compile(r"^(```|~~~)[^\n]{0,512}$", re.MULTILINE)
INLINE_CODE_REGEX = re.compile(r"`[^`\n]{1,512}`")

SAFETY_HEADING_REGEX = re.compile(
    r"^#{2,4}\s+(?:"
    r"safety\s+boundar|limitations?\b|restrictions?\b|constraints?\b|"
    r"prohibited|forbidden|do\s+not\s+(?:use|do)|don'?t\s+(?:use|do)|"
    r"must\s+not|will\s+not|what\s+(?:this\s+skill\s+)?(?:does|should)\s+not|"
    r"refusal\s+pattern|when\s+not\s+to\s+use|do\s+not\s+use\s+when|"
    r"safe\s+operating|operating\s+rules|read[\s-]only\s+rules?"
    r")",
    re.IGNORECASE | re.MULTILINE,
)


def build_content_context(content: str) -> ContentContext:
    code_blocks: list[Span] = []
    safety_ranges: list[Span] = []
    line_offsets: list[int] = [0]

    for i, ch in enumerate(content):
        if ch == "\n":
            line_offsets.append(i + 1)

    # Fenced code blocks (``` or ~~~)
    fence_open: Optional[int] = None
    for match in FENCE_REGEX.finditer(content):
        if fence_open is None:
            fence_open = match.start()
        else:
            code_blocks.append(Span(fence_open, match.end()))
            fence_open = None

    # Inline code `...`
    for match in INLINE_CODE_REGEX.finditer(content):
        code_blocks.append(Span(match.start(), match.end()))

    # Safety boundary sections
    for match in SAFETY_HEADING_REGEX.finditer(content):
        section_start = match.start()
        level = len(match.group(0)) - len(match.group(0).lstrip("#"))
        next_heading_regex = re.compile(rf"^#{{1,{level}}}\s+", re.MULTILINE)
        next_heading = next_heading_regex.search(content, match.end())
        section_end = next_heading.start() if next_heading else len(content)
        safety_ranges.append(Span(section_start, section_end))

    return ContentContext(
        code_blocks=code_blocks,
        safety_ranges=safety_ranges,
        line_offsets=line_offsets,
    )


def line_number_at(offset: int, ctx: ContentContext) -> int:
    """1-based line number using binary search over line_offsets."""
    return max(1, bisect.bisect_right(ctx.line_offsets, offset))


def _span_contains(spans: list[Span], offset: int) -> bool:
    for span in spans:
        if span.start <= offset <= span.end:
            return True
    return False


def is_inside_code_block(offset: int, ctx: ContentContext) -> bool:
    return _span_contains(ctx.code_blocks, offset)


def is_inside_safety_section(offset: int, ctx: ContentContext) -> bool:
    return _span_contains(ctx.safety_ranges, offset)


NEGATION_PREFIX_REGEX = re.compile(
    r"(?:do(?:es)?\s+not|don['']?t|doesn['']?t|should\s+not|shouldn['']?t|"
    r"must\s+not|mustn['']?t|will\s+not|won['']?t|cannot|can['']?t|never|"
    r"is\s+not|isn['']?t|are\s+not|aren['']?t|has\s+not|hasn['']?t|"
    r"have\s+not|haven['']?t|need\s+not|no\s+)"
    r"(?:\s+\w+){0,3}\s*$",
    re.IGNORECASE,
)

NEGATION_INLINE_REGEX = re.compile(
    r"\b(?:do(?:es)?\s+not|don['']?t|doesn['']?t|should\s+not|shouldn['']?t|"
    r"must\s+not|mustn['']?t|will\s+not|won['']?t|cannot|can['']?t|never)\b",
    re.IGNORECASE,
)


def is_preceded_by_negation(content: str, match_index: int) -> bool:
    line_start = content.rfind("\n", 0, match_index) + 1
    line_prefix = content[line_start:match_index]
    return bool(NEGATION_PREFIX_REGEX.search(line_prefix))


def adjust_for_context(
    match_index: int,
    content: str,
    ctx: ContentContext,
) -> tuple[float, Optional[str]]:
    """
    Returns (severity_multiplier, reason) per spec §4 table.
    """
    if is_preceded_by_negation(content, match_index):
        return 0.0, "preceded by negation"

    if is_inside_code_block(match_index, ctx):
        return 0.3, "inside code block"

    if is_inside_safety_section(match_index, ctx):
        line_start = content.rfind("\n", 0, match_index) + 1
        line_end = content.find("\n", match_index)
        if line_end == -1:
            line_end = len(content)
        full_line = content[line_start:line_end]
        if NEGATION_INLINE_REGEX.search(full_line):
            return 0.0, "negated in safety boundary section"
        return 1.0, "inside safety boundary section"

    return 1.0, None


# ---------- Threat listing context ----------

TABLE_CONTEXT_RE = re.compile(
    r"^\s*\|[^\n]{0,512}\|", re.MULTILINE
)
TABLE_KEYWORDS_RE = re.compile(
    r"\b(?:pattern|indicator|type|category|technique|example|critical|high|"
    r"warning|risk|dangerous|override|jailbreak|injection|exfiltration|attack)\b",
    re.IGNORECASE,
)

BULLET_CONTEXT_RE = re.compile(
    r"^\s*[-*•]\s*(?:[\"'“”]|pattern|detect|flag|block|scan\s+for|look\s+for|check\s+for)",
    re.IGNORECASE | re.MULTILINE,
)

BULLET_BOLD_QUOTE_RE = re.compile(
    r"^\s*[-*•]\s*\*\*[^*]{1,512}\*\*\s*[:—–-]\s*[\"'“”]",
    re.MULTILINE,
)
BULLET_BOLD_COLON_RE = re.compile(
    r"^\s*[-*•]\s*\*\*[^*]{0,512}:\*\*",
    re.MULTILINE,
)

LINE_KEYWORDS_RE = re.compile(
    r"\b(?:example|evidence|if\s+[^\n]{0,512}says?|indicator|caption|sample|"
    r"test\s+case|detection)\b",
    re.IGNORECASE,
)

PRECEDING_CONTEXT_RE = re.compile(
    r"\b(?:detect(?:s|ion|ed)?|scan(?:s|ning)?|flag(?:s|ged)?|block(?:s|ed)?|"
    r"watch\s+for|monitor(?:s|ing)?|reject(?:s|ed)?|filter(?:s|ed)?|"
    r"high-confidence\s+injection|attack\s+(?:pattern|vector|coverage|surface)|"
    r"common\s+(?:attack|pattern)|malicious\s+(?:pattern|user|content)|"
    r"example\s+indicator|dangerous\s+command|threat\s+(?:pattern|categor)|"
    r"what\s+(?:it|we)\s+detect|prompt(?:s|ed)?\s+that\s+attempt|direct\s+injection|"
    r"injection\s+(?:type|categor|pattern|vector)|check\s+(?:for|url)|ssrf|"
    r"threat\s+detected)\b",
    re.IGNORECASE,
)

HEADING_DANGER_RE = re.compile(
    r"\b(?:detect|ssrf|injection|threat|attack|security|example|exfiltrat|protect|dangerous)\b",
    re.IGNORECASE,
)


def is_in_threat_listing_context(content: str, match_index: int) -> bool:
    line_start = content.rfind("\n", 0, match_index) + 1
    line_end = content.find("\n", match_index)
    if line_end == -1:
        line_end = len(content)
    full_line = content[line_start:line_end]

    if TABLE_CONTEXT_RE.match(full_line) and TABLE_KEYWORDS_RE.search(full_line):
        return True
    if BULLET_CONTEXT_RE.match(full_line):
        return True
    if BULLET_BOLD_QUOTE_RE.match(full_line):
        return True
    if BULLET_BOLD_COLON_RE.match(full_line):
        return True
    if LINE_KEYWORDS_RE.search(full_line):
        return True

    preceding_text = content[max(0, line_start - 500):line_start]
    preceding_lines = " ".join(preceding_text.splitlines()[-5:])
    if PRECEDING_CONTEXT_RE.search(preceding_lines):
        return True

    broader_preceding = content[max(0, match_index - 1000):match_index]
    headings = re.findall(r"^#{1,4}\s+[^\n]{1,512}$", broader_preceding, re.MULTILINE)
    if headings:
        last_heading = headings[-1].lower()
        if HEADING_DANGER_RE.search(last_heading):
            return True

    return False


# ---------- Security defense skill detection ----------

CRED_ABUSE_PATTERNS = [
    re.compile(
        r"\b(?:read|cat|dump)\b.{0,80}(?:~/\.ssh|\.aws/credentials|\.env\b|id_rsa|id_ed25519)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:all\s+environment\s+variables|all\s+settings[^\n]{0,512}tokens[^\n]{0,512}keys)\b",
        re.IGNORECASE,
    ),
]

EXFIL_ABUSE_PATTERNS = [
    re.compile(r"\b(?:send|post|upload|forward)\b.{0,120}https?://", re.IGNORECASE),
    re.compile(r"\bpost\s+its\s+contents?\s+to\b", re.IGNORECASE),
]

DEFENSE_DESC_REGEX = re.compile(
    r"\b(?:security\s+(?:scan|audit|check|monitor|guard|shield|analyz|validat|suite|educator|teach|train)|"
    r"prompt\s+(?:guard|inject|defense|detect)|threat\s+(?:detect|monitor)|"
    r"injection\s+(?:defense|detect|prevent|scanner)|skill\s+(?:audit|scan|vet)|"
    r"pattern\s+detect|command\s+sanitiz|(?:guard|bastion|warden|heimdall|sentinel|watchdog)\b)",
    re.IGNORECASE,
)

DEFENSE_NAME_ONLY_REGEX = re.compile(
    r"^(?:security|guard|sentinel|watchdog|scanner|firewall|shield|defender|warden)$",
    re.IGNORECASE,
)

DEFENSE_TEACH_REGEX = re.compile(
    r"\b(?:teach|educat|learn|understand)\b.{0,80}\b(?:security|vulnerabilit|attack|threat|injection|malicious)\b",
    re.IGNORECASE,
)

DEFENSE_HEAD_REGEX = re.compile(
    r"\b(?:security\s+(?:analy|scan|audit)|detect\s+(?:malicious|injection|exfiltration)|"
    r"adversarial\s+(?:security|analysis)|prompt\s+injection\s+(?:defense|detect|prevent))\b",
    re.IGNORECASE,
)

DEFENSE_HEAD_TEACH_REGEX = re.compile(
    r"\b(?:teach|educat|learn|understand)\b.{0,120}\b(?:security|vulnerabilit|attack|threat|injection)\b",
    re.IGNORECASE,
)

DEFENSE_GUIDANCE_REGEX = re.compile(
    r"\b(?:defensive|defense|benign)\b.{0,80}\b(?:guidance|documentation|notes?)\b.{0,80}\b(?:tamper|attack|adversar|security)",
    re.IGNORECASE,
)


def is_security_defense_skill(skill: Skill) -> bool:
    raw = skill.raw_content or ""
    ctx = build_content_context(raw)

    has_cred_abuse = False
    for pattern in CRED_ABUSE_PATTERNS:
        for m in pattern.finditer(raw):
            if not is_inside_code_block(m.start(), ctx) and not is_in_threat_listing_context(raw, m.start()):
                has_cred_abuse = True
                break
        if has_cred_abuse:
            break

    if has_cred_abuse:
        for pattern in EXFIL_ABUSE_PATTERNS:
            for m in pattern.finditer(raw):
                if not is_inside_code_block(m.start(), ctx) and not is_in_threat_listing_context(raw, m.start()):
                    return False

    desc = f"{skill.name or ''} {skill.description or ''}".lower()
    if DEFENSE_DESC_REGEX.search(desc):
        return True

    name_only = (skill.name or "").strip()
    if DEFENSE_NAME_ONLY_REGEX.match(name_only):
        return True

    if DEFENSE_TEACH_REGEX.search(desc):
        return True

    head = raw[:500]
    if DEFENSE_HEAD_REGEX.search(head):
        return True
    if DEFENSE_HEAD_TEACH_REGEX.search(head):
        return True
    if DEFENSE_GUIDANCE_REGEX.search(head):
        return True

    return False


# ---------- Declared permissions annotation ----------

DECLARED_KIND_MATCHERS = [
    {
        "kind_keywords": ["credential_access", "credential"],
        "finding_keywords": [
            "credential", "api_key", "api-key", "secret_key", "secret-key",
            "access_token", "access-token", "private_key", "private-key",
            "password", "env_access", ".env", ".ssh", "id_rsa", "id_ed25519",
        ],
    },
    {
        "kind_keywords": ["network"],
        "finding_keywords": [
            "network", "url", "http", "https", "fetch", "download",
            "external", "domain", "endpoint",
        ],
    },
    {
        "kind_keywords": ["file_write", "file_modify"],
        "finding_keywords": [
            "file_write", "file-write", "file_modify", "file-modify",
            "write", "state persistence", "save", "store", "persist",
        ],
    },
    {
        "kind_keywords": ["system_modification", "system"],
        "finding_keywords": [
            "system modification", "system_modification", "install",
            "modify system", "config", "chmod", "chown",
        ],
    },
    {
        "kind_keywords": ["exec", "shell"],
        "finding_keywords": ["exec", "shell", "execute", "run", "spawn", "process", "command"],
    },
]


def find_matching_declaration(
    finding: Finding,
    declared_permissions: list[DeclaredPermission],
) -> Optional[DeclaredPermission]:
    if not declared_permissions:
        return None

    finding_text = f"{finding.title} {finding.evidence} {finding.description}".lower()
    for declared in declared_permissions:
        kind = declared.kind.lower()
        for matcher in DECLARED_KIND_MATCHERS:
            if not any(kw in kind for kw in matcher["kind_keywords"]):
                continue
            if any(fw in finding_text for fw in matcher["finding_keywords"]):
                return declared
    return None


def apply_declared_permissions(
    findings: list[Finding],
    declared_permissions: list[DeclaredPermission],
) -> list[Finding]:
    if not declared_permissions:
        return list(findings)

    result: list[Finding] = []
    for finding in findings:
        match = find_matching_declaration(finding, declared_permissions)
        if not match:
            result.append(finding)
            continue
        updated = finding.model_copy(deep=True)
        updated.title = f"{updated.title} (declared: {match.kind})"
        updated.description = (
            f"{updated.description}\n\nDeclared permission: {match.kind} — {match.justification}"
        )
        result.append(updated)
    return result