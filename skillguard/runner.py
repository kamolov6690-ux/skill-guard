from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Optional

from .analyzers.behavioral import analyze_behavioral
from .analyzers.binary import analyze_binaries
from .analyzers.code_safety import analyze_code_safety
from .analyzers.companion_code import analyze_companion_code, collect_companion_files
from .analyzers.content import analyze_content
from .analyzers.dependencies import analyze_dependencies
from .analyzers.injection import analyze_injection
from .analyzers.permissions import analyze_permissions
from .analyzers.semantic import analyze_semantic
from .models import CategoryResult, Finding, Metadata, Report, Skill
from .parser import parse_skill
from .scoring import (
    CATEGORY_WEIGHTS,
    SCANNER_VERSION,
    build_report,
    make_category_result,
)

ANALYZERS: list[tuple[str, Callable[[Skill], CategoryResult]]] = [
    ("injection", analyze_injection),
    ("behavioral", analyze_behavioral),
    ("code-safety", analyze_code_safety),
    ("content", analyze_content),
    ("dependencies", analyze_dependencies),
    ("permissions", analyze_permissions),
]

SKILL_FILENAMES = ("SKILL.md", "skill.md", "SKILLS.md", "skills.md")


def _error_result(category: str, exc: Exception) -> CategoryResult:
    return CategoryResult(
        score=50,
        weight=CATEGORY_WEIGHTS.get(category, 0.0),
        findings=[
            Finding(
                id=f"ERR-{category.upper()}",
                category=category,
                severity="high",
                title=f"Analyzer error in {category}",
                description=f"Analyzer crashed: {exc}",
                deduction=50,
                recommendation="Investigate analyzer failure.",
            )
        ],
        summary=f"Analyzer {category} failed: {exc}",
    )


def _run_analyzers(skill: Skill) -> dict[str, CategoryResult]:
    categories: dict[str, CategoryResult] = {}
    for name, func in ANALYZERS:
        try:
            categories[name] = func(skill)
        except Exception as exc:  # noqa: BLE001
            categories[name] = _error_result(name, exc)
    return categories


def _merge_findings(categories: dict[str, CategoryResult], findings: list[Finding]) -> None:
    if not findings:
        return
    touched: set[str] = set()
    for finding in findings:
        cat = finding.category
        if cat not in categories:
            categories[cat] = make_category_result(cat, [])
        categories[cat].findings.append(finding)
        touched.add(cat)
    for cat in touched:
        categories[cat] = make_category_result(
            cat, categories[cat].findings, categories[cat].summary
        )


def _metadata(skill: Skill, duration_ms: int) -> Metadata:
    return Metadata(
        scanner_version=SCANNER_VERSION,
        duration_ms=duration_ms,
        skill_format=skill.format,
        skill_name=skill.name,
        skill_description=skill.description,
    )


def scan_content(content: str, name: Optional[str] = None, deep: bool = False) -> Report:
    start = time.perf_counter()
    skill = parse_skill(content)
    if name and not skill.name:
        skill.name = name

    categories = _run_analyzers(skill)

    if deep:
        try:
            semantic_findings = analyze_semantic(skill)
        except Exception:  # noqa: BLE001
            semantic_findings = None
        if semantic_findings:
            _merge_findings(categories, semantic_findings)

    duration_ms = int((time.perf_counter() - start) * 1000)
    return build_report(categories, _metadata(skill, duration_ms))


def _find_skill_file(directory: Path) -> Optional[Path]:
    for name in SKILL_FILENAMES:
        candidate = directory / name
        if candidate.is_file():
            return candidate
    for entry in sorted(directory.iterdir()):
        if entry.is_file() and entry.name.lower() in ("skill.md", "skills.md"):
            return entry
    return None


def scan_directory(directory: Path) -> Report:
    start = time.perf_counter()
    directory = Path(directory)
    skill_file = _find_skill_file(directory)
    if skill_file is None:
        raise FileNotFoundError(f"SKILL.md not found in {directory}")

    content = skill_file.read_text(encoding="utf-8", errors="replace")
    skill = parse_skill(content)
    categories = _run_analyzers(skill)

    companion_files = collect_companion_files(directory)
    if companion_files:
        companion_findings = analyze_companion_code(skill, companion_files)
        _merge_findings(categories, companion_findings)

    all_files = [p for p in directory.rglob("*") if p.is_file()]
    binary_findings = analyze_binaries(all_files)
    _merge_findings(categories, binary_findings)

    duration_ms = int((time.perf_counter() - start) * 1000)
    return build_report(categories, _metadata(skill, duration_ms))


def _looks_like_skill_content(text: str) -> bool:
    if "\n" in text:
        return True
    if text.lstrip().startswith(("---", "#")):
        return True
    return False


def scan_target(target: str, deep: bool = False) -> Report:
    path = Path(target)
    if path.exists() and path.is_dir():
        return scan_directory(path)
    if path.exists() and path.is_file():
        content = path.read_text(encoding="utf-8", errors="replace")
        return scan_content(content, name=path.name, deep=deep)
    if target.startswith(("http://", "https://")):
        from .source import fetch_skill_from_url

        content = fetch_skill_from_url(target)
        return scan_content(content, deep=deep)
    if _looks_like_skill_content(target):
        return scan_content(target, deep=deep)
    raise FileNotFoundError(
        f"Target not found and not valid inline content: {target}"
    )