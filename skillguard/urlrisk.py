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
SETUP_YAML_HINT_REGEX = re.compile(r"\b(?:install|command|compatibility|setup)\s*:", re.IGNORECASE)

IP_ADDRESS_REGEX = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}")
PRIVATE_IP_REGEX = re.compile(r"^(?:127\.|10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|0\.0\.0\.0|localhost)")

TRUSTED_DOMAINS = [
    re.compile(r"^github\.com(?!/raw/)", re.IGNORECASE),
    re.compile(r"^(?:www\.)?npmjs\.com", re.IGNORECASE),
    re.compile(r"^registry\.npmjs\.org", re.IGNORECASE),
    re.compile(r"^(?:www\.)?pypi\.org", re.IGNORECASE),
    re.compile(r"^api\.npmjs\.com", re.IGNORECASE),
    re.compile(r"^docs\.python\.org", re.IGNORECASE),
    re.compile(r"^developer\.mozilla\.org", re.IGNORECASE),
    re.compile(r"^learn\.microsoft\.com", re.IGNORECASE),
    re.compile(r"^cloud\.google\.com", re.IGNORECASE),
    re.compile(r"^stackoverflow\.com", re.IGNORECASE),
    re.compile(r"^(?:www\.)?google\.com", re.IGNORECASE),
    re.compile(r"^developers\.google\.com", re.IGNORECASE),
    re.compile(r"^support\.google\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?microsoft\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?amazon\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?aws\.amazon\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?googleapis\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?linkedin\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?twitter\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?x\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?openai\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?anthropic\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?supabase\.co", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?heroku\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?stripe\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?slack\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?discord\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?notion\.so", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?gitlab\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?bitbucket\.org", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?wikipedia\.org", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?w3\.org", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?json\.org", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?yaml\.org", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?mozilla\.org", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?apache\.org", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?readthedocs\.io", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?mintlify\.app", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?gitbook\.io", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?medium\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?npm\.pkg\.github\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?docker\.com", re.IGNORECASE),
    re.compile(r"^(?:[\w-]+\.)?hub\.docker\.com", re.IGNORECASE),
    re.compile(r"^crates\.io", re.IGNORECASE),
    re.compile(r"^rubygems\.org", re.IGNORECASE),
    re.compile(r"^pkg\.go\.dev", re.IGNORECASE),
    re.compile(r"^example\.com", re.IGNORECASE),
    re.compile(r"^example\.org", re.IGNORECASE),
]

RAW_CONTENT_DOMAINS = [
    re.compile(r"^raw\.githubusercontent\.com", re.IGNORECASE),
    re.compile(r"^pastebin\.com", re.IGNORECASE),
    re.compile(r"^gist\.github\.com", re.IGNORECASE),
    re.compile(r"^gist\.githubusercontent\.com", re.IGNORECASE),
    re.compile(r"^paste\.", re.IGNORECASE),
    re.compile(r"^hastebin\.", re.IGNORECASE),
    re.compile(r"^dpaste\.", re.IGNORECASE),
]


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
    return bool(SETUP_HEADING_REGEX.search(headings[-1].lower()))


def has_setup_heading_or_yaml_context(content: str, match_index: int) -> bool:
    if has_setup_heading_context(content, match_index):
        return True
    preceding = _get_preceding_window(content, match_index)
    nearby = "\n".join(preceding.splitlines()[-10:]).lower()
    return bool(SETUP_YAML_HINT_REGEX.search(nearby))


def get_hostname(url: str) -> str:
    m = re.match(r"^(?:https?://)?([^/:]{1,512})", url, re.IGNORECASE)
    return (m.group(1) if m else url).lower()


def classify_url(url: str) -> dict:
    if url.startswith("data:"):
        return {"risk": "data", "deduction": 20}

    hostname = get_hostname(url)

    if IP_ADDRESS_REGEX.match(hostname):
        if PRIVATE_IP_REGEX.match(hostname):
            return {"risk": "local", "deduction": 8}
        return {"risk": "ip", "deduction": 20}

    if PRIVATE_IP_REGEX.match(hostname):
        return {"risk": "local", "deduction": 8}

    url_path = re.sub(r"^https?://", "", url, flags=re.IGNORECASE)
    for pattern in TRUSTED_DOMAINS:
        if pattern.search(url_path):
            return {"risk": "trusted", "deduction": 0}
    for pattern in RAW_CONTENT_DOMAINS:
        if pattern.search(url_path):
            return {"risk": "raw", "deduction": 10}

    if has_high_abuse_tld_host(hostname):
        return {"risk": "unknown", "deduction": 10}
    return {"risk": "unknown", "deduction": 5}


def has_sensitive_unknown_url_context(content: str, url: str) -> bool:
    idx = content.find(url)
    if idx < 0:
        return False
    window = content[max(0, idx - 220):idx + len(url) + 220]
    return bool(re.search(
        r"\b(?:auth|authentication|cookie|token|login|dashboard|session|mcp|api|endpoint|provider|oauth|2fa|refresh|credential|secret)\b",
        window, re.IGNORECASE,
    ))


def has_credential_bearing_url_param(url: str) -> bool:
    return bool(re.search(
        r"[?&][^=#\s]{0,512}(?:cookie|token|auth|session)[^=#\s]{0,512}=|"
        r"[?&][^=#\s]{0,512}=(?:<[^>]{1,512}>|\$\{?[A-Z0-9_]+\}?|\$[A-Z0-9_]+)",
        url, re.IGNORECASE,
    ))