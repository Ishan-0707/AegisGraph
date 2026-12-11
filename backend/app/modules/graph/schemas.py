"""Pydantic v2 schemas for Phase 5 Graph Infrastructure & Relationship Intelligence APIs."""

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

GraphNodeType = Literal[
    "workspace",
    "asset",
    "user",
    "identity",
    "network_address",
    "software_package",
    "vulnerability",
    "detection",
    "finding",
    "repository",
    "sensitive_resource",
]

GraphEdgeType = Literal[
    "HAS_ASSET",
    "RUNS_PACKAGE",
    "HAS_VULNERABILITY",
    "AFFECTED_BY",
    "CONNECTS_TO",
    "ASSOCIATED_WITH",
    "AUTHENTICATES_TO",
    "HAS_PERMISSION",
    "ACCESSES",
    "TRIGGERED",
    "OBSERVED_ON",
    "CONTAINS",
    "DEPENDS_ON",
]

EdgeClassification = Literal["observed", "inferred"]


class GraphNodeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    node_key: str
    entity_type: GraphNodeType
    display_name: str
    source_table: str
    source_id: str
    attributes_json: dict[str, Any]
    provenance_json: dict[str, Any]
    is_active: bool
    created_at: datetime
    updated_at: datetime


class GraphEdgeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    source_node_id: uuid.UUID
    target_node_id: uuid.UUID
    relationship_type: GraphEdgeType
    classification: EdgeClassification
    confidence: float | None
    provenance_source: str
    evidence_ref: str
    metadata_json: dict[str, Any]
    is_active: bool
    first_observed_at: datetime
    last_observed_at: datetime
    created_at: datetime
    updated_at: datetime


class GraphNodeListResponse(BaseModel):
    items: list[GraphNodeOut]
    total: int
    page: int
    page_size: int


class GraphEdgeListResponse(BaseModel):
    items: list[GraphEdgeOut]
    total: int
    page: int
    page_size: int


class GraphSyncRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    workspace_id: uuid.UUID
    triggered_by: uuid.UUID | None
    status: str
    nodes_upserted: int
    edges_upserted: int
    nodes_deactivated: int
    edges_deactivated: int
    duration_ms: int | None
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class GraphOverviewResponse(BaseModel):
    total_nodes: int
    total_edges: int
    by_entity_type: dict[str, int]
    by_relationship_type: dict[str, int]
    by_classification: dict[str, int]
    connected_components: int
    isolated_nodes: int
    density: float
    asset_relationship_count: int
    vulnerability_exposure_edges: int
    methodology_notes: list[str]
    latest_sync_run: GraphSyncRunOut | None = None


class GraphEdgeWithPeersOut(BaseModel):
    edge: GraphEdgeOut
    source_node: GraphNodeOut
    target_node: GraphNodeOut


class GraphNodeDetailResponse(BaseModel):
    node: GraphNodeOut
    in_degree: int
    out_degree: int
    total_degree: int
    outgoing_edges: list[GraphEdgeWithPeersOut]
    incoming_edges: list[GraphEdgeWithPeersOut]
    associated_assets: list[GraphNodeOut]
    related_vulnerabilities: list[GraphNodeOut]


class GraphNeighborhoodNodeOut(BaseModel):
    node: GraphNodeOut
    hop_distance: int


class GraphNeighborhoodResponse(BaseModel):
    root_node: GraphNodeOut
    depth: int
    truncated: bool
    nodes: list[GraphNeighborhoodNodeOut]
    edges: list[GraphEdgeOut]


class GraphVisualizationResponse(BaseModel):
    total_matching_nodes: int
    truncated: bool
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]


class EntityRelationshipsResponse(BaseModel):
    entity_type: str
    source_id: str
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeWithPeersOut]


class CentralityNodeItem(BaseModel):
    node_id: uuid.UUID
    display_name: str
    entity_type: str
    source_table: str
    source_id: str
    in_degree: int
    out_degree: int
    total_degree: int
    degree_centrality: float
    betweenness_centrality: float


class CentralityAnalyticsResponse(BaseModel):
    total_nodes_evaluated: int
    sampled_betweenness_k: int | None
    items: list[CentralityNodeItem]
    methodology_notes: list[str]


class ComponentSampleNode(BaseModel):
    id: uuid.UUID
    display_name: str
    entity_type: str


class ConnectedComponentItem(BaseModel):
    component_index: int
    node_count: int
    edge_count: int
    density: float
    by_entity_type: dict[str, int]
    sample_nodes: list[ComponentSampleNode]


class ConnectedComponentsResponse(BaseModel):
    total_components: int
    items: list[ConnectedComponentItem]


class BlastRadiusTargetOut(BaseModel):
    id: uuid.UUID
    display_name: str
    entity_type: str
    hop_distance: int


class BlastRadiusResponse(BaseModel):
    root_node_id: uuid.UUID
    root_display_name: str
    root_entity_type: str
    max_hops: int
    in_degree: int
    out_degree: int
    direct_neighbors_count: int
    multi_hop_reachable_count: int
    total_reachable_nodes: int
    reachable_by_entity_type: dict[str, int]
    sample_reachable_nodes: list[BlastRadiusTargetOut]
    limitation_notice: str


class GraphSyncRequest(BaseModel):
    execute_async: bool = Field(default=False)
