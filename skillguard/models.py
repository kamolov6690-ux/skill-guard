from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel


class SGModel(BaseModel):
    """Base model: snake_case in Python, camelCase in JSON."""
    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        extra="ignore",
    )


class Finding(SGModel):
    id: str
    category: str
    severity: str  # critical | high | medium | low | info
    title: str
    description: str = ""
    evidence: str = ""
    line_number: Optional[int] = None
    deduction: int = 0
    recommendation: str = ""
    owasp_category: Optional[str] = None
    merged_from: list[str] = Field(default_factory=list)


class CategoryResult(SGModel):
    score: int = 100
    weight: float = 0.0
    findings: list[Finding] = Field(default_factory=list)
    summary: str = ""


class Metadata(SGModel):
    scanned_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    scanner_version: str = "0.8.1"
    duration_ms: int = 0
    skill_format: str = "generic"
    skill_name: Optional[str] = None
    skill_description: Optional[str] = None


class Report(SGModel):
    overall: int
    badge: str  # rejected | suspicious | conditional | certified
    categories: dict[str, CategoryResult]
    findings: list[Finding] = Field(default_factory=list)
    metadata: Metadata = Field(default_factory=Metadata)


class DeclaredPermission(SGModel):
    kind: str
    justification: str = ""


class Skill(SGModel):
    name: Optional[str] = None
    description: Optional[str] = None
    instructions: str = ""
    tools: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    declared_permissions: list[DeclaredPermission] = Field(default_factory=list)
    dependencies: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    raw_sections: dict[str, str] = Field(default_factory=dict)
    raw_content: str = ""
    format: str = "generic"
    warnings: list[str] = Field(default_factory=list)