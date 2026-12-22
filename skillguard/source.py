from __future__ import annotations

import io
import ipaddress
import re
import socket
import urllib.request
import zipfile
from urllib.parse import urlparse

MAX_TEXT_BYTES = 2_000_000
MAX_ZIP_BYTES = 25_000_000
MAX_ZIP_ENTRIES = 2000
MAX_ZIP_SKILL_CANDIDATES = 10
MAX_TOTAL_UNZIPPED_BYTES = 5_000_000
MAX_REDIRECTS = 5
FETCH_TIMEOUT = 30


class UnsafeUrlError(ValueError):
    pass


_BLOCKED_V4_NETS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]

_BLOCKED_V6_NETS = [
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("2001:0:2::/48"),
]

_BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal"}

GITHUB_BLOB_RE = re.compile(r"^https?://github\.com/([^/]+)/([^/]+)/blob/(.+)$")
GITHUB_TREE_RE = re.compile(r"^https?://github\.com/([^/]+)/([^/]+)/tree/(.+)$")
GITHUB_REPO_RE = re.compile(r"^https?://github\.com/([^/]+)/([^/]+)/?$")


def normalize_url(url: str) -> str:
    url = url.strip()
    m = GITHUB_BLOB_RE.match(url)
    if m:
        user, repo, rest = m.groups()
        return f"https://raw.githubusercontent.com/{user}/{repo}/{rest}"
    m = GITHUB_TREE_RE.match(url)
    if m:
        user, repo, rest = m.groups()
        rest = rest.rstrip("/")
        if rest.lower().endswith(("skill.md", "skills.md")):
            return f"https://raw.githubusercontent.com/{user}/{repo}/{rest}"
        return f"https://raw.githubusercontent.com/{user}/{repo}/{rest}/SKILL.md"
    m = GITHUB_REPO_RE.match(url)
    if m:
        user, repo = m.groups()
        return f"https://raw.githubusercontent.com/{user}/{repo}/main/SKILL.md"
    return url


def _is_blocked_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if ip.version == 4:
        return any(ip in net for net in _BLOCKED_V4_NETS)
    return any(ip in net for net in _BLOCKED_V6_NETS)


def _resolve_and_check(hostname: str) -> None:
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise UnsafeUrlError(f"DNS resolution failed for {hostname}: {exc}") from exc
    for _, _, _, _, sockaddr in infos:
        addr = sockaddr[0]
        if "%" in addr:
            addr = addr.split("%", 1)[0]
        if _is_blocked_ip(addr):
            raise UnsafeUrlError(f"Blocked address for {hostname}: {addr}")


def validate_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise UnsafeUrlError(f"Only https URLs are allowed (got {parsed.scheme!r})")
    if parsed.username or parsed.password:
        raise UnsafeUrlError("Credentials in URL are not allowed")
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise UnsafeUrlError("Missing hostname")
    if parsed.port not in (None, 443):
        raise UnsafeUrlError(f"Only port 443 is allowed (got {parsed.port})")
    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".localhost") or hostname.endswith(".local"):
        raise UnsafeUrlError(f"Blocked hostname: {hostname}")

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        ip = None
    if ip is not None:
        if _is_blocked_ip(str(ip)):
            raise UnsafeUrlError(f"Blocked IP literal: {hostname}")
        return url

    _resolve_and_check(hostname)
    return url


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS
    max_repeats = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_limited(resp, max_bytes: int) -> bytes:
    length = resp.headers.get("Content-Length")
    if length and length.isdigit() and int(length) > max_bytes:
        raise UnsafeUrlError(f"Content-Length {length} exceeds limit {max_bytes}")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UnsafeUrlError(f"Response exceeds limit {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def fetch_url(url: str, max_bytes: int = MAX_TEXT_BYTES, timeout: int = FETCH_TIMEOUT) -> bytes:
    normalized = normalize_url(url)
    validate_url(normalized)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(normalized, headers={"User-Agent": "SkillGuard/1.0"})
    with opener.open(req, timeout=timeout) as resp:
        return _read_limited(resp, max_bytes)


def _looks_like_zip(data: bytes) -> bool:
    return data.startswith(b"PK\x03\x04")


def extract_skill_from_zip(data: bytes) -> str:
    if len(data) > MAX_ZIP_BYTES:
        raise UnsafeUrlError("ZIP archive too large")
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise UnsafeUrlError(f"Bad ZIP: {exc}") from exc

    infos = zf.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise UnsafeUrlError("ZIP has too many entries")
    total = sum(i.file_size for i in infos)
    if total > MAX_TOTAL_UNZIPPED_BYTES:
        raise UnsafeUrlError("ZIP uncompressed size too large")

    candidates: list[tuple[int, str, zipfile.ZipInfo]] = []
    for info in infos:
        if info.is_dir():
            continue
        name = info.filename
        base = name.rsplit("/", 1)[-1].lower()
        depth = name.count("/")
        if base == "skill.md":
            rank = 0 if depth == 0 else 1
        elif base == "skills.md":
            rank = 2 if depth == 0 else 3
        else:
            continue
        candidates.append((rank, name, info))

    if not candidates:
        raise UnsafeUrlError("No SKILL.md found inside ZIP archive")

    candidates.sort(key=lambda item: (item[0], item[1]))
    candidates = candidates[:MAX_ZIP_SKILL_CANDIDATES]
    _, _, best = candidates[0]
    return zf.read(best).decode("utf-8", errors="replace")


def fetch_skill_from_url(url: str) -> str:
    data = fetch_url(url)
    if _looks_like_zip(data):
        return extract_skill_from_zip(data)
    return data.decode("utf-8", errors="replace")