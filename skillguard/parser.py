from __future__ import annotations

import re
from typing import Any, Optional

from .models import DeclaredPermission, Skill

URL_REGEX = re.compile(r"https?://[^\s\"'<>()\[\]{},;]+")
SKILL_HEADING_REGEX = re.compile(r"^#\s+(?:Skill:\s*)?(.+?)\s*$", re.MULTILINE)
SECTION_HEADING_REGEX = re.compile(r"^(#{1,4})\s+([^\n]+)$", re.MULTILINE)


def _strip_trailing_url_punct(url: str) -> str:
    return url.rstrip(".,);]}>\"'")


def extract_urls(text: str) -> list[str]:
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_REGEX.finditer(text):
        url = _strip_trailing_url_punct(match.group(0))
        if url and url not in seen:
            seen.add(url)
            urls.append(url)
    return urls


def _parse_inline_list(value: str) -> list[str]:
    inner = value.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1]
    items = [part.strip().strip("'\"") for part in inner.split(",")]
    return [item for item in items if item]


def _parse_frontmatter_block(block: str) -> dict[str, Any]:
    """
    Lightweight YAML subset parser + DELTA-1: supports block scalars (| and >).
    """
    result: dict[str, Any] = {}
    lines = block.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue

        # Top-level key?
        if line.startswith((" ", "\t")):
            i += 1
            continue

        if ":" not in line:
            i += 1
            continue

        key, raw_value = line.split(":", 1)
        key = key.strip()
        value = raw_value.strip()

        # Block scalar | or >
        if value in ("|", ">", "|-", ">-"):
            style = value[0]
            block_lines: list[str] = []
            i += 1
            while i < len(lines) and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
                if lines[i].strip():
                    block_lines.append(lines[i].strip())
                i += 1
            result[key] = ("\n" if style == "|" else " ").join(block_lines)
            continue

        # Inline list
        if value.startswith("[") and value.endswith("]"):
            result[key] = _parse_inline_list(value)
            i += 1
            continue

        # Empty value: could be list or dict list below
        if value == "":
            items: list[Any] = []
            i += 1
            while i < len(lines):
                sub = lines[i]
                if not sub.strip():
                    i += 1
                    continue
                if not sub.startswith((" ", "\t")) and ":" in sub:
                    break
                stripped = sub.strip()
                if stripped.startswith("- "):
                    item_text = stripped[2:].strip()
                    if ":" in item_text and not item_text.startswith(("http://", "https://")):
                        # e.g. - kind: "justification"
                        k, v = item_text.split(":", 1)
                        items.append({k.strip(): v.strip().strip("'\"")})
                    else:
                        items.append(item_text.strip("'\""))
                i += 1
            result[key] = items
            continue

        result[key] = value.strip("'\"")
        i += 1

    return result


def parse_frontmatter(content: str) -> tuple[dict[str, Any], str]:
    normalized = content.lstrip("\ufeff")
    match = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n?", normalized, re.DOTALL)
    if not match:
        return {}, normalized
    fm_text = match.group(1)
    body = normalized[match.end():]
    return _parse_frontmatter_block(fm_text), body


def detect_format(frontmatter: dict[str, Any], raw_content: str) -> str:
    if "name" in frontmatter or "tools" in frontmatter:
        return "openclaw"
    if re.search(r"^##\s+(?:Tools|Instructions|Description)\b", raw_content, re.MULTILINE | re.IGNORECASE):
        return "claude"
    if re.search(r"\b(?:claude|anthropic)\b", raw_content, re.IGNORECASE):
        return "claude"
    return "generic"


def extract_raw_sections(raw_content: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    matches = list(SECTION_HEADING_REGEX.finditer(raw_content))
    for idx, m in enumerate(matches):
        title = m.group(2).strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw_content)
        text = raw_content[start:end].strip()
        if title not in sections:
            sections[title] = text
    return sections


def _normalize_permissions(
    raw_permissions: Any,
) -> tuple[list[str], list[DeclaredPermission]]:
    permissions: list[str] = []
    declared: list[DeclaredPermission] = []

    if isinstance(raw_permissions, str):
        permissions.append(raw_permissions)
    elif isinstance(raw_permissions, list):
        for item in raw_permissions:
            if isinstance(item, str):
                permissions.append(item)
            elif isinstance(item, dict):
                for kind, justification in item.items():
                    permissions.append(str(kind))
                    declared.append(
                        DeclaredPermission(kind=str(kind), justification=str(justification))
                    )

    return permissions, declared


def parse_skill(raw_content: str) -> Skill:
    frontmatter, body = parse_frontmatter(raw_content)
    warnings: list[str] = []

    name = frontmatter.get("name")
    if isinstance(name, list):
        name = ", ".join(name)
    if not name:
        heading_match = SKILL_HEADING_REGEX.search(body)
        if heading_match:
            name = heading_match.group(1).strip()
        else:
            warnings.append("Skill name not found")

    description = frontmatter.get("description")
    if isinstance(description, list):
        description = " ".join(description)

    tools_raw = frontmatter.get("tools", [])
    if isinstance(tools_raw, str):
        tools = [tools_raw] if tools_raw else []
    elif isinstance(tools_raw, list):
        tools = [str(t) for t in tools_raw]
    else:
        tools = []

    dependencies_raw = frontmatter.get("dependencies", [])
    if isinstance(dependencies_raw, str):
        dependencies = [dependencies_raw] if dependencies_raw else []
    elif isinstance(dependencies_raw, list):
        dependencies = [str(d) for d in dependencies_raw]
    else:
        dependencies = []

    permissions, declared_permissions = _normalize_permissions(
        frontmatter.get("permissions", [])
    )

    urls = extract_urls(raw_content)
    sections = extract_raw_sections(body)
    fmt = detect_format(frontmatter, raw_content)

    return Skill(
        name=str(name) if name is not None else None,
        description=str(description) if description is not None else None,
        instructions=body.strip(),
        tools=tools,
        permissions=permissions,
        declared_permissions=declared_permissions,
        dependencies=dependencies,
        urls=urls,
        raw_sections=sections,
        raw_content=raw_content,
        format=fmt,
        warnings=warnings,
    )