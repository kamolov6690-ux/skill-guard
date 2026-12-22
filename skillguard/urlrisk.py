from __future__ import annotations

import re

KNOWN_INSTALLER_DOMAIN_PATTERNS = [
    re.compile(r"deno\.land", re.IGNORECASE),
    re.compile(r"bun\.sh", re.IGNORECASE),
    re.compile(r"rustup\.rs", re.IGNORECASE),
    re.compile(r"sh\.rustup\.rs", re.IGNORECASE),
    re.compile(r"get\.docker\.com", re.IGNORECASE),
    re.compile(r"install\.python-poetry\.org", re.IGNORECASE),
    re.compile(r"raw\.githubusercontent\.com/nvm-sh", re.IGNORECASE),
    re.compile(r"raw\.githubusercontent\.com/Homebrew", re.IGNORECASE),
    re.compile(r"raw\.githubusercontent\.com/golangci", re.IGNORECASE),
    re.compile(r"foundry\.paradigm\.xyz", re.IGNORECASE),
    re.compile(r"tailscale\.com(?:/install)?", re.IGNORECASE),
    re.compile(r"opencode\.ai(?:/install)?", re.IGNORECASE),
    re.compile(r"get\.pnpm\.io", re.IGNORECASE),
    re.compile(r"volta\.sh", re.IGNORECASE),
]

HIGH_ABUSE_TLD = r"(?:xyz|top|buzz|click|loan|gq|ml|cf|tk|pw|cc|icu|cam|sbs)"
HIGH_ABUSE_TLD_HOST_REGEX = re.compile(rf"\.{HIGH_ABUSE_TLD}$", re.IGNORECASE)
HIGH_ABUSE_TLD_IN_TEXT_REGEX = re.compile(rf"\.{HIGH_ABUSE_TLD}(?:/|\b)", re.IGNORECASE)

KNOWN_TLD_REGEX = re.compile(r"\.(com|org|io|dev|sh|rs|land|cloud|app|ai|so|net|co)/", re.IGNORECASE)
RAW_IP_REGEX = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
HTTPS_REGEX = re.compile(r"https://", re.IGNORECASE)

SETUP_HEADING_REGEX = re.compile(
    r"\b(?:prerequisit(?:es?)?|install|setup|getting\s+started|requirements?|dependencies)\b",
    re.IGNORECASE,
)
SETUP_YAML_HINT_REGEX = re.compile(
    r"\b(?:install|command|compatibility|setup)\s*:",
    re.IGNORECASE,
)


def is_known_installer_target(text: str) -> bool:
    return any(p.search(text) for p in KNOWN_INSTALLER_DOMAIN_PATTERNS)


def has_high_abuse_tld_host(hostname: str) -> bool:
    return bool(HIGH_ABUSE_TLD_HOST_REGEX.search(hostname))


def has_high_abuse_tld_in_text(text: str) -> bool:
    return bool(HIGH_ABUSE_TLD_IN_TEXT_REGEX.search(text))


def _get_preceding_window(content: str, match_index: int) -> str:
    return content[max(0, match_index - 1000):match_index]


def has_setup_heading_context(content: str, match_index: int) -> bool:
    preceding = _get_preceding_window(content, match_index)
    headings = re.findall(r"^#{1,4}\s+.+$", preceding, re.MULTILINE)
    if not headings:
        return False
    last_heading = headings[-1].lower()
    return bool(SETUP_HEADING_REGEX.search(last_heading))


def has_setup_heading_or_yaml_context(content: str, match_index: int) -> bool:
    if has_setup_heading_context(content, match_index):
        return True
    preceding = _get_preceding_window(content, match_index)
    nearby_lines = "\n".join(preceding.splitlines()[-10:]).lower()
    return bool(SETUP_YAML_HINT_REGEX.search(nearby_lines))