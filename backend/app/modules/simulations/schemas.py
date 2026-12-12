"""Pydantic schemas for non-destructive security posture simulations."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

ScenarioType = Literal[
    "remediate_vulnerabilities",
    "isolate_asset",
    "restrict_network_connection",
    "remove_permission_edge",
    "apply_security_control",
    "reduce_asset_exposure",
    "composite",
]
SimulationStatus = Literal["queued", "running", "completed", "failed"]


class ExposureReductionChange(BaseModel):
    asset_id: uuid.UUID
    new_criticality: Literal["critical", "high", "medium", "low"] | None = None
    remove_internet_facing: bool = True


class ProposedSimulationChanges(BaseModel):
    """Proposed defensive changes applied only to an isolated graph copy."""

    vulnerability_ids: list[uuid.UUID] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    isolate_asset_ids: list[uuid.UUID] = Field(default_factory=list)
    remove_edge_ids: list[uuid.UUID] = Field(default_factory=list)
    remove_permission_node_ids: list[uuid.UUID] = Field(default_factory=list)
    control_name: str | None = Field(default=None, max_length=120)
    control_target_asset_ids: list[uuid.UUID] = Field(default_factory=list)
    exposure_reductions: list[ExposureReductionChange] = Field(default_factory=list)
    max_hops: int = Field(default=5, ge=1, le=6)
    include_inferred: bool = True


class CreateSimulationRequest(BaseModel):
    name: str = Field(min_length=3, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    scenario_type: ScenarioType
    proposed_changes: ProposedSimulationChanges
    investigation_id: uuid.UUID | None = None
    run_async: bool = False


class SimulationRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    created_by: uuid.UUID | None
    investigation_id: uuid.UUID | None
    celery_task_id: str | None
    name: str
    description: str | None
    scenario_type: str
    proposed_changes_json: dict[str, Any]
    status: str
    baseline_snapshot_json: dict[str, Any]
    simulated_result_json: dict[str, Any]
    delta_summary_json: dict[str, Any]
    assumptions_json: list[str]
    limitations_json: list[str]
    error_message: str | None
    duration_ms: float | None
    completed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class SimulationRunListResponse(BaseModel):
    items: list[SimulationRunOut]
    total: int
    limit: int
    offset: int


class SimulationOptionsResponse(BaseModel):
    """Selectable live workspace entities available when building a scenario."""

    assets: list[dict[str, Any]]
    vulnerabilities: list[dict[str, Any]]
    restrictable_edges: list[dict[str, Any]]
    permission_edges: list[dict[str, Any]]
    entry_points: list[dict[str, Any]]
    crown_jewels: list[dict[str, Any]]
