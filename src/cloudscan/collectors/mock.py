"""Mock collector: reads sample AWS-API-shaped JSON. Needs no credentials or network."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from importlib import resources as importlib_resources
from pathlib import Path
from typing import Any

from ..exceptions import DatasetError
from ..validation import validate_dataset_name
from .base import BaseCollector

MAX_DATASET_BYTES = 10 * 1024 * 1024
_PLACEHOLDER = re.compile(r"^\{\{days_ago:(\d{1,5})\}\}$")


def builtin_dataset_names() -> list[str]:
    root = importlib_resources.files("cloudscan.data.mock")
    return sorted(p.name[:-5] for p in root.iterdir() if p.name.endswith(".json"))


def _resolve(value: Any, now: datetime) -> Any:
    """Replace '{{days_ago:N}}' strings with ISO timestamps relative to 'now'."""
    if isinstance(value, str):
        m = _PLACEHOLDER.match(value)
        return (now - timedelta(days=int(m.group(1)))).isoformat() if m else value
    if isinstance(value, list):
        return [_resolve(v, now) for v in value]
    if isinstance(value, dict):
        return {k: _resolve(v, now) for k, v in value.items()}
    return value


class MockCollector(BaseCollector):
    source = "mock"

    def __init__(self, dataset: str = "insecure", path: str | Path | None = None, now: datetime | None = None):
        self.path = Path(path) if path else None
        self.now = now or datetime.now(timezone.utc)
        if self.path:
            self.dataset = self.path.stem
        else:
            self.dataset = validate_dataset_name(dataset)

    def describe(self) -> str:
        return f"mock:{self.dataset}"

    def _read_text(self) -> str:
        if self.path:
            if not self.path.is_file():
                raise DatasetError(f"Mock dataset file not found: {self.path}")
            if self.path.stat().st_size > MAX_DATASET_BYTES:
                raise DatasetError("Mock dataset file is too large (limit 10 MB)")
            return self.path.read_text(encoding="utf-8")
        names = builtin_dataset_names()
        if self.dataset not in names:
            raise DatasetError(f"Unknown mock dataset {self.dataset!r}. Available: {', '.join(names)}")
        return (importlib_resources.files("cloudscan.data.mock") / f"{self.dataset}.json").read_text("utf-8")

    def collect_raw(self) -> dict[str, Any]:
        try:
            raw = json.loads(self._read_text())
        except json.JSONDecodeError as exc:
            raise DatasetError(f"Mock dataset {self.dataset!r} is not valid JSON: {exc}") from exc
        if not isinstance(raw, dict) or "account_id" not in raw:
            raise DatasetError("Mock dataset must be a JSON object containing 'account_id'")
        raw = _resolve(raw, self.now)
        raw.setdefault("issues", [])
        raw.setdefault("regions", ["us-east-1"])
        raw["_collector_metadata"] = {"mode": "mock", "note": "Sample data - not a real AWS account"}
        return raw
