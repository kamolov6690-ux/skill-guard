from __future__ import annotations

from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from .models import Report
from .runner import scan_content, scan_directory, scan_target
from .sarif import build_sarif_log
from .scoring import SCANNER_VERSION
from .source import UnsafeUrlError, normalize_url, validate_url

router = APIRouter()


class ScanRequest(BaseModel):
    name: Optional[str] = None
    content: Optional[str] = None
    path: Optional[str] = None
    url: Optional[str] = None
    deep: bool = False


class BatchScanRequest(BaseModel):
    targets: list[str]
    deep: bool = False


def _do_scan(req: ScanRequest) -> Report:
    provided = [x for x in (req.content, req.path, req.url) if x]
    if len(provided) != 1:
        raise HTTPException(
            status_code=422,
            detail="Provide exactly one of: content, path, url",
        )

    try:
        if req.content is not None:
            return scan_content(req.content, name=req.name, deep=req.deep)

        if req.path is not None:
            p = Path(req.path)
            if p.is_dir():
                return scan_directory(p)
            return scan_target(req.path, deep=req.deep)

        return scan_target(req.url, deep=req.deep)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except UnsafeUrlError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/health")
def health():
    return {"version": "1.0.0", "rules_version": f"agentverus-{SCANNER_VERSION}"}


@router.post("/scan", response_model=Report)
def scan_endpoint(req: ScanRequest):
    return _do_scan(req)


@router.post("/scan/batch")
def scan_batch_endpoint(req: BatchScanRequest):
    reports = []
    failures = []

    for target in req.targets:
        try:
            report = scan_target(target, deep=req.deep)
            reports.append({
                "target": target,
                "report": report.model_dump(by_alias=True),
            })
        except Exception as exc:  # noqa: BLE001
            failures.append({"target": target, "error": str(exc)})

    return {"reports": reports, "failures": failures}


@router.post("/scan/sarif")
def scan_sarif_endpoint(req: ScanRequest):
    report = _do_scan(req)
    target = req.path or req.url or req.name or "SKILL.md"
    return build_sarif_log(report, target=target)


@router.get("/normalize-url")
def normalize_url_endpoint(url: str = Query(...)):
    normalized = normalize_url(url)
    try:
        validate_url(normalized)
        safe = True
    except UnsafeUrlError:
        safe = False
    return {"url": url, "normalized": normalized, "safe": safe}