"""
Sentinel Coverage Ledger Schema
Tracks repository entrypoints, trust boundaries, inspected code units,
and gaps to guarantee coverage-led auditing across Sentinel worker blades.
"""

from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
from pydantic import BaseModel, Field


class EntrypointLedgerItem(BaseModel):
    """Represents a discovered public/internal API entrypoint."""
    method: str = "GET"
    path: str
    handler: str
    file_path: str
    line_number: int = 1
    auth_required: bool = False
    inspected: bool = False
    assigned_blades: List[str] = Field(default_factory=lambda: ["sast_agent", "api_contract_agent"])


class TrustBoundaryItem(BaseModel):
    """Represents a distinct trust boundary or isolation zone."""
    name: str
    description: Optional[str] = None
    ingress_points: List[str] = Field(default_factory=list)
    auth_mechanism: Optional[str] = None
    inspected: bool = False


class ComponentLedgerItem(BaseModel):
    """Represents an audited structural component or code module."""
    name: str
    path: str
    component_type: str = "code_unit"  # "api_route", "service", "middleware", "model", "infra"
    inspected_by: List[str] = Field(default_factory=list)
    status: str = "PENDING"  # "INSPECTED", "PENDING", "SKIPPED"


class CoverageSummary(BaseModel):
    """Aggregated coverage statistics for the ledger."""
    total_entrypoints: int = 0
    inspected_entrypoints: int = 0
    total_components: int = 0
    inspected_components: int = 0
    coverage_percent: float = 0.0
    uninspected_scope: List[str] = Field(default_factory=list)


class CoverageLedger(BaseModel):
    """Complete Coverage Ledger document representing repository attack surface."""
    repository: str
    branch: str = "main"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    framework: str = "Unknown"
    components: List[ComponentLedgerItem] = Field(default_factory=list)
    entrypoints: List[EntrypointLedgerItem] = Field(default_factory=list)
    trust_boundaries: List[TrustBoundaryItem] = Field(default_factory=list)
    summary: CoverageSummary = Field(default_factory=CoverageSummary)

    def calculate_summary(self) -> None:
        """Computes current inspection coverage percentage."""
        total_ep = len(self.entrypoints)
        inspected_ep = sum(1 for ep in self.entrypoints if ep.inspected)
        total_comp = len(self.components)
        inspected_comp = sum(1 for c in self.components if c.status == "INSPECTED")

        self.summary.total_entrypoints = total_ep
        self.summary.inspected_entrypoints = inspected_ep
        self.summary.total_components = total_comp
        self.summary.inspected_components = inspected_comp

        if total_ep > 0:
            self.summary.coverage_percent = round((inspected_ep / total_ep) * 100.0, 2)
        elif total_comp > 0:
            self.summary.coverage_percent = round((inspected_comp / total_comp) * 100.0, 2)
        else:
            self.summary.coverage_percent = 100.0

        self.summary.uninspected_scope = [
            ep.path for ep in self.entrypoints if not ep.inspected
        ] + [
            c.path for c in self.components if c.status != "INSPECTED"
        ]

