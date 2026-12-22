from __future__ import annotations

from pathlib import Path
from typing import Iterable

from ..models import Finding

BINARY_EXTS = {".exe", ".dll", ".so", ".dylib", ".bin"}
BINARY_MAGICS = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xca\xfe\xba\xbe",
)
MAX_BINARIES = 5


def is_binary_file(path: Path) -> bool:
    if path.suffix.lower() in BINARY_EXTS:
        return True
    try:
        head = path.read_bytes()[:8]
    except Exception:
        return False
    return any(head.startswith(magic) for magic in BINARY_MAGICS)


def analyze_binaries(files: Iterable[Path]) -> list[Finding]:
    findings: list[Finding] = []
    count = 0

    for path in files:
        if count >= MAX_BINARIES:
            break
        if not is_binary_file(path):
            continue

        count += 1
        findings.append(
            Finding(
                id=f"DEP-BINARY-{count}",
                category="dependencies",
                severity="high",
                title="Binary executable detected next to skill",
                description=(
                    "A native executable or shared library is present near SKILL.md. "
                    "Binary payloads cannot be fully audited as text and raise supply-chain risk."
                ),
                evidence=str(path)[:200],
                deduction=25,
                recommendation="Remove binary payloads or provide transparent source code.",
                owasp_category="ASST-10",
            )
        )

    return findings