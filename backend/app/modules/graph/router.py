"""Workspace-scoped HTTP routes for Phase 5 Graph Infrastructure & NetworkX Analytics."""

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.modules.auth.dependencies import (
    WorkspaceContext,
    get_client_ip,
    require_permission,
)
from app.modules.auth.rbac import Permission
from app.modules.graph.schemas import (
    BlastRadiusResponse,
    CentralityAnalyticsResponse,
    ConnectedComponentsResponse,
    EdgeClassification,
    EntityRelationshipsResponse,
    GraphEdgeListResponse,
    GraphEdgeType,
    GraphEdgeWithPeersOut,
    GraphNeighborhoodResponse,
    GraphNodeDetailResponse,
    GraphNodeListResponse,
    GraphNodeType,
    GraphOverviewResponse,
    GraphSyncRequest,
    GraphSyncRunOut,
    GraphVisualizationResponse,
)
from app.modules.graph.service import (
    get_centrality_analytics,
    get_components_analytics,
    get_graph_edge_detail,
    get_graph_node_detail,
    get_graph_overview,
    get_graph_visualization,
    get_node_blast_radius,
    get_node_neighborhood,
    list_graph_edges,
    list_graph_nodes,
    list_graph_sync_runs,
    lookup_entity_relationships,
    trigger_graph_sync,
)

router = APIRouter(
    prefix="/workspaces/{workspace_id}/graph",
    tags=["Graph Infrastructure & Analytics"],
)


@router.get(
    "/overview",
    response_model=GraphOverviewResponse,
    summary="Retrieve workspace graph statistics and synchronization readiness",
)
def graph_overview(
    workspace_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> GraphOverviewResponse:
    return get_graph_overview(db, workspace_id=ctx.workspace.id)


@router.get(
    "/visualization",
    response_model=GraphVisualizationResponse,
    summary="Retrieve bounded workspace nodes and edges for Cytoscape visualization",
)
def graph_visualization(
    workspace_id: uuid.UUID,
    entity_types: list[GraphNodeType] | None = Query(default=None),
    relationship_types: list[GraphEdgeType] | None = Query(default=None),
    classification: EdgeClassification | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=250, ge=1, le=500),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> GraphVisualizationResponse:
    return get_graph_visualization(
        db,
        workspace_id=ctx.workspace.id,
        entity_types=list(entity_types) if entity_types else None,
        relationship_types=list(relationship_types) if relationship_types else None,
        classification=classification,
        search=search,
        limit=limit,
    )


@router.get(
    "/nodes",
    response_model=GraphNodeListResponse,
    summary="List paginated graph entities in the workspace",
)
def list_nodes_route(
    workspace_id: uuid.UUID,
    entity_type: GraphNodeType | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> GraphNodeListResponse:
    return list_graph_nodes(
        db,
        workspace_id=ctx.workspace.id,
        entity_type=entity_type,
        search=search,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/nodes/{node_id}",
    response_model=GraphNodeDetailResponse,
    summary="Retrieve graph node details, connected entities, and provenance",
)
def get_node_route(
    workspace_id: uuid.UUID,
    node_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> GraphNodeDetailResponse:
    return get_graph_node_detail(db, workspace_id=ctx.workspace.id, node_id=node_id)


@router.get(
    "/nodes/{node_id}/neighborhood",
    response_model=GraphNeighborhoodResponse,
    summary="Explore bounded k-hop neighborhood around a graph node",
)
def get_neighborhood_route(
    workspace_id: uuid.UUID,
    node_id: uuid.UUID,
    depth: int = Query(default=1, ge=1, le=3),
    limit: int = Query(default=150, ge=1, le=300),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> GraphNeighborhoodResponse:
    return get_node_neighborhood(
        db,
        workspace_id=ctx.workspace.id,
        node_id=node_id,
        depth=depth,
        limit=limit,
    )


@router.get(
    "/nodes/{node_id}/blast-radius",
    response_model=BlastRadiusResponse,
    summary="Compute structural downstream blast-radius summary for a node",
)
def get_blast_radius_route(
    workspace_id: uuid.UUID,
    node_id: uuid.UUID,
    max_hops: int = Query(default=3, ge=1, le=4),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> BlastRadiusResponse:
    return get_node_blast_radius(
        db,
        workspace_id=ctx.workspace.id,
        node_id=node_id,
        max_hops=max_hops,
    )


@router.get(
    "/edges",
    response_model=GraphEdgeListResponse,
    summary="List paginated workspace graph relationships",
)
def list_edges_route(
    workspace_id: uuid.UUID,
    relationship_type: GraphEdgeType | None = Query(default=None),
    classification: EdgeClassification | None = Query(default=None),
    source_node_id: uuid.UUID | None = Query(default=None),
    target_node_id: uuid.UUID | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> GraphEdgeListResponse:
    return list_graph_edges(
        db,
        workspace_id=ctx.workspace.id,
        relationship_type=relationship_type,
        classification=classification,
        source_node_id=source_node_id,
        target_node_id=target_node_id,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/edges/{edge_id}",
    response_model=GraphEdgeWithPeersOut,
    summary="Retrieve relationship details, evidence reference, and endpoint nodes",
)
def get_edge_route(
    workspace_id: uuid.UUID,
    edge_id: uuid.UUID,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> GraphEdgeWithPeersOut:
    return get_graph_edge_detail(db, workspace_id=ctx.workspace.id, edge_id=edge_id)


@router.get(
    "/entities/{entity_type}/{source_id}/relationships",
    response_model=EntityRelationshipsResponse,
    summary="Look up graph relationships by canonical domain entity type and source ID",
)
def entity_relationships_route(
    workspace_id: uuid.UUID,
    entity_type: GraphNodeType,
    source_id: str,
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> EntityRelationshipsResponse:
    return lookup_entity_relationships(
        db,
        workspace_id=ctx.workspace.id,
        entity_type=entity_type,
        source_id=source_id,
    )


@router.get(
    "/analytics/centrality",
    response_model=CentralityAnalyticsResponse,
    summary="Compute NetworkX degree and betweenness centrality rankings",
)
def centrality_route(
    workspace_id: uuid.UUID,
    top_k: int = Query(default=25, ge=1, le=100),
    entity_type: GraphNodeType | None = Query(default=None),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> CentralityAnalyticsResponse:
    return get_centrality_analytics(
        db,
        workspace_id=ctx.workspace.id,
        top_k=top_k,
        entity_type=entity_type,
    )


@router.get(
    "/analytics/components",
    response_model=ConnectedComponentsResponse,
    summary="Summarize weakly connected components in the workspace graph",
)
def components_route(
    workspace_id: uuid.UUID,
    limit: int = Query(default=20, ge=1, le=50),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> ConnectedComponentsResponse:
    return get_components_analytics(db, workspace_id=ctx.workspace.id, limit=limit)


@router.get(
    "/sync-runs",
    response_model=list[GraphSyncRunOut],
    summary="List recent graph synchronization runs and status",
)
def sync_runs_route(
    workspace_id: uuid.UUID,
    limit: int = Query(default=15, ge=1, le=50),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_READ)),
) -> list[GraphSyncRunOut]:
    return list_graph_sync_runs(db, workspace_id=ctx.workspace.id, limit=limit)


@router.post(
    "/sync",
    response_model=GraphSyncRunOut,
    summary="Synchronize workspace assets, packages, vulnerabilities, and findings into graph",
)
def trigger_sync_route(
    workspace_id: uuid.UUID,
    request: Request,
    payload: GraphSyncRequest = GraphSyncRequest(),
    db: Session = Depends(get_db),
    ctx: WorkspaceContext = Depends(require_permission(Permission.GRAPH_SYNC)),
) -> GraphSyncRunOut:
    return trigger_graph_sync(
        db,
        workspace_id=ctx.workspace.id,
        actor=ctx.user,
        payload=payload,
        ip_address=get_client_ip(request),
    )
