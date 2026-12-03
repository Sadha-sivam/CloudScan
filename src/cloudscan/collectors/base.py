"""Collector interface. Only the collector differs between mock and live AWS mode."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from ..models import CollectionIssue, CollectionResult, Provider
from ..normalize import normalize_bundle


class BaseCollector(ABC):
    source: str = ""
    provider: Provider = Provider.AWS

    @abstractmethod
    def collect_raw(self) -> dict[str, Any]:
        """Return a raw bundle (see cloudscan.normalize)."""

    @abstractmethod
    def describe(self) -> str:
        """Human-readable label of what is being scanned."""

    def api_operations(self) -> list[str]:
        return []

    def collect(self) -> CollectionResult:
        raw = self.collect_raw()
        return CollectionResult(
            source=self.source,  # type: ignore[arg-type]
            provider=self.provider,
            account_id=raw.get("account_id"),
            dataset=self.describe(),
            description=(raw.get("_meta") or {}).get("description"),
            regions=list(raw.get("regions", [])),
            resources=normalize_bundle(raw),
            issues=[CollectionIssue(**i) for i in raw.get("issues", [])],
            metadata=dict(raw.get("_collector_metadata", {})),
        )
