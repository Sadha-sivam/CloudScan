"""FastAPI layer. Same core as the CLI and dashboard.

Security model: binds to localhost by default (see the CLI). Live AWS scans are refused unless
CLOUDSCAN_API_KEY is configured; when it is, every endpoint except /health needs the ``X-API-Key`` header.
"""

from __future__ import annotations

import hmac
import threading
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import __version__
from .collectors.mock import MockCollector, builtin_dataset_names
from .config import ScannerConfig
from .exceptions import CloudScanError, CollectionError, ConfigurationError, DatasetError
from .models import Finding, ResolvedFinding, ScanRecord, ScanResult, Severity
from .reporting import render
from .rules import RuleEngine, load_rules
from .rules.config import load_rule_config
from .scanner import run_scan
from .storage import Database
from .validation import (
    validate_dataset_name,
    validate_external_id,
    validate_profile,
    validate_regions,
    validate_role_arn,
)

MEDIA = {"json": "application/json", "csv": "text/csv", "html": "text/html"}


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: Literal["mock", "aws"] = "mock"
    dataset: str = "insecure"
    profile: str | None = None
    regions: list[str] | None = None
    role_arn: str | None = None
    external_id: str | None = Field(default=None, repr=False)
    expected_account_id: str | None = Field(default=None, pattern=r"^\d{12}$")
    services: list[str] | None = Field(default=None, max_length=30)

    @field_validator("dataset")
    @classmethod
    def _ds(cls, v: str) -> str:
        return validate_dataset_name(v)

    @field_validator("profile")
    @classmethod
    def _profile(cls, v: str | None) -> str | None:
        return validate_profile(v) if v else None

    @field_validator("regions")
    @classmethod
    def _regions(cls, v: list[str] | None) -> list[str] | None:
        return validate_regions(v) if v else None

    @field_validator("role_arn")
    @classmethod
    def _role(cls, v: str | None) -> str | None:
        return validate_role_arn(v) if v else None

    @field_validator("external_id")
    @classmethod
    def _ext(cls, v: str | None) -> str | None:
        return validate_external_id(v) if v else None


class ScanDetail(BaseModel):
    scan: ScanRecord
    findings: list[Finding]
    resolved: list[ResolvedFinding]
    unverified: list[ResolvedFinding]


def _detail(r: ScanResult) -> ScanDetail:
    return ScanDetail(scan=r.scan, findings=r.findings, resolved=r.resolved, unverified=r.unverified)


_scan_lock = threading.Lock()


def create_app(config: ScannerConfig | None = None) -> FastAPI:
    cfg = config or ScannerConfig.from_env()
    db = Database(cfg.db_path)
    app = FastAPI(title="CloudScan API", version=__version__,
                  description="Read-only cloud security misconfiguration scanner. Never modifies cloud resources.")

    def require_key(x_api_key: Annotated[str | None, Header()] = None) -> None:
        if cfg.api_key is None:
            return
        if not x_api_key or not hmac.compare_digest(x_api_key.encode(), cfg.api_key.get_secret_value().encode()):
            raise HTTPException(status_code=401, detail="Missing or invalid X-API-Key header")

    auth = [Depends(require_key)]

    @app.exception_handler(ConfigurationError)
    async def _config_error(_: Request, exc: ConfigurationError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(DatasetError)
    async def _dataset_error(_: Request, exc: DatasetError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(CollectionError)
    async def _collection_error(_: Request, exc: CollectionError) -> JSONResponse:
        return JSONResponse(status_code=502, content={"detail": str(exc)})

    @app.exception_handler(CloudScanError)
    async def _generic_error(_: Request, exc: CloudScanError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/datasets", dependencies=auth)
    def datasets() -> list[str]:
        return builtin_dataset_names()

    @app.get("/rules", dependencies=auth)
    def rules(service: str | None = None) -> list[dict]:
        return [
            {"id": r.id, "title": r.title, "severity": r.severity.value, "service": r.service, "category": r.category,
             "description": r.description, "impact": r.impact, "benchmarks": r.benchmarks}
            for r in load_rules() if not service or r.service.lower() == service.lower()
        ]

    @app.post("/scans", dependencies=auth, status_code=201)
    def create_scan(req: ScanRequest) -> ScanDetail:
        if req.source == "mock":
            collector = MockCollector(dataset=req.dataset)
        else:
            if cfg.api_key is None:
                raise HTTPException(status_code=403, detail="Live AWS scans over the API require CLOUDSCAN_API_KEY to be set")
            from .collectors.aws import AWSCollector

            collector = AWSCollector(
                profile=req.profile or cfg.aws_profile, regions=req.regions or list(cfg.aws_regions) or None,
                role_arn=req.role_arn or cfg.aws_role_arn,
                external_id=req.external_id or (cfg.aws_external_id.get_secret_value() if cfg.aws_external_id else None),
                expected_account_id=req.expected_account_id or cfg.expected_account_id, services=req.services,
            )
        if not _scan_lock.acquire(blocking=False):  # one scan at a time: scans are slow and a flood of them is a DoS vector
            raise HTTPException(status_code=409, detail="A scan is already running; try again when it finishes")
        try:
            return _detail(run_scan(collector, db, engine=RuleEngine(config=load_rule_config(cfg.rule_config_path))))
        finally:
            _scan_lock.release()

    @app.get("/scans", dependencies=auth)
    def list_scans(limit: Annotated[int, Query(ge=1, le=500)] = 50) -> list[ScanRecord]:
        return db.list_scans(limit)

    @app.get("/scans/{scan_id}", dependencies=auth)
    def get_scan(scan_id: int) -> ScanDetail:
        result = db.get_scan(scan_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return _detail(result)

    @app.get("/scans/{scan_id}/findings", dependencies=auth)
    def findings(scan_id: int, severity: str | None = None, status: Literal["NEW", "OPEN", "REOPENED"] | None = None,
                 service: str | None = None) -> list[Finding]:
        result = db.get_scan(scan_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        out = result.findings
        if severity:
            try:
                floor = Severity.parse(severity)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            out = [f for f in out if f.severity.rank >= floor.rank]
        if status:
            out = [f for f in out if f.status.value == status]
        if service:
            out = [f for f in out if f.service.lower() == service.lower()]
        return out

    @app.get("/compare", dependencies=auth)
    def compare(base: int, target: int) -> dict:
        from .compare import compare_scans

        a, b = db.get_scan(base), db.get_scan(target)
        if a is None or b is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return compare_scans(a, b)

    @app.get("/scans/{scan_id}/executive", dependencies=auth)
    def executive(scan_id: int) -> Response:
        from .compare import render_executive_html

        r = db.get_scan(scan_id)
        if r is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        return Response(render_executive_html(r), media_type="text/html", headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})

    @app.get("/scans/{scan_id}/report", dependencies=auth)
    def report(scan_id: int, format: Literal["json", "csv", "html"] = "json") -> Response:
        result = db.get_scan(scan_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'", "X-Content-Type-Options": "nosniff"}
        if format != "html":
            headers["Content-Disposition"] = f'attachment; filename="cloudscan-scan-{scan_id}.{format}"'
        return Response(content=render(result, format), media_type=MEDIA[format], headers=headers)

    return app
