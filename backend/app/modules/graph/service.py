"""Service layer for Phase 5 workspace-isolated Graph & Analytics endpoints."""

import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.celery_app import celery_app
from app.core.exceptions import AppError
from app.modules.audit.service import record_audit_event
from app.modules.auth.models import User
from app.modules.graph.analytics import (
    build_workspace_nx_graph,
    compute_blast_radius,
    compute_centrality_analytics,
    compute_connected_components,
    compute_graph_overview,
    extract_k_hop_neighborhood,
)
from app.modules.graph.models import GraphEdge, GraphNode, GraphSyncRun
from app.modules.graph.schemas import (
    BlastRadiusResponse,
    CentralityAnalyticsResponse,
    ConnectedComponentsResponse,
    EntityRelationshipsResponse,
    GraphEdgeListResponse,
    GraphEdgeOut,
    GraphEdgeWithPeersOut,
    GraphNeighborhoodNodeOut,
    GraphNeighborhoodResponse,
    GraphNodeDetailResponse,
    GraphNodeListResponse,
    GraphNodeOut,
    GraphOverviewResponse,
    GraphSyncRequest,
    GraphSyncRunOut,
    GraphVisualizationResponse,
)
from app.modules.graph.sync import sync_workspace_graph


def _get_node_or_404(
    db: Session, *, workspace_id: uuid.UUID, node_id: uuid.UUID
) -> GraphNode:
    node = db.scalar(
        select(GraphNode).where(
            GraphNode.id == node_id,
            GraphNode.workspace_id == workspace_id,
            GraphNode.is_active.is_(True),
        )
    )
    if node is None:
        raise AppError(
            "Graph node not found in workspace.",
            code="graph_node_not_found",
            status_code=404,
        )
    return node


def _get_edge_or_404(
    db: Session, *, workspace_id: uuid.UUID, edge_id: uuid.UUID
) -> GraphEdge:
    edge = db.scalar(
        select(GraphEdge).where(
            GraphEdge.id == edge_id,
            GraphEdge.workspace_id == workspace_id,
            GraphEdge.is_active.is_(True),
        )
    )
    if edge is None:
        raise AppError(
            "Graph relationship not found in workspace.",
            code="graph_edge_not_found",
            status_code=404,
        )
    return edge


def get_graph_overview(db: Session, *, workspace_id: uuid.UUID) -> GraphOverviewResponse:
    graph, node_map, edges = build_workspace_nx_graph(db, workspace_id=workspace_id)
    stats = compute_graph_overview(graph, node_map, edges)
    latest_sync = db.scalar(
        select(GraphSyncRun)
        .where(GraphSyncRun.workspace_id == workspace_id)
        .order_by(GraphSyncRun.created_at.desc())
        .limit(1)
    )
    return GraphOverviewResponse(
        **stats,
        latest_sync_run=GraphSyncRunOut.model_validate(latest_sync) if latest_sync else None,
    )


def list_graph_nodes(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    entity_type: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> GraphNodeListResponse:
    filters = [GraphNode.workspace_id == workspace_id, GraphNode.is_active.is_(True)]
    if entity_type:
        filters.append(GraphNode.entity_type == entity_type)
    if search and search.strip():
        term = f"%{search.strip()}%"
        filters.append(
            or_(
                GraphNode.display_name.ilike(term),
                GraphNode.source_id.ilike(term),
                GraphNode.node_key.ilike(term),
            )
        )

    total = db.scalar(select(func.count()).select_from(GraphNode).where(*filters)) or 0
    rows = db.scalars(
        select(GraphNode)
        .where(*filters)
        .order_by(GraphNode.entity_type.asc(), GraphNode.display_name.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return GraphNodeListResponse(
        items=[GraphNodeOut.model_validate(r) for r in rows],
        total=int(total),
        page=page,
        page_size=page_size,
    )


def get_graph_node_detail(
    db: Session, *, workspace_id: uuid.UUID, node_id: uuid.UUID
) -> GraphNodeDetailResponse:
    node = _get_node_or_404(db, workspace_id=workspace_id, node_id=node_id)
    outgoing = db.scalars(
        select(GraphEdge).where(
            GraphEdge.workspace_id == workspace_id,
            GraphEdge.source_node_id == node.id,
            GraphEdge.is_active.is_(True),
        )
    ).all()
    incoming = db.scalars(
        select(GraphEdge).where(
            GraphEdge.workspace_id == workspace_id,
            GraphEdge.target_node_id == node.id,
            GraphEdge.is_active.is_(True),
        )
    ).all()

    peer_ids = {node.id}
    for e in [*outgoing, *incoming]:
        peer_ids.add(e.source_node_id)
        peer_ids.add(e.target_node_id)

    nodes_by_id = {
        n.id: n
        for n in db.scalars(
            select(GraphNode).where(
                GraphNode.workspace_id == workspace_id,
                GraphNode.id.in_(peer_ids),
                GraphNode.is_active.is_(True),
            )
        ).all()
    }

    def wrap_edge(edge: GraphEdge) -> GraphEdgeWithPeersOut | None:
        s = nodes_by_id.get(edge.source_node_id)
        t = nodes_by_id.get(edge.target_node_id)
        if s is None or t is None:
            return None
        return GraphEdgeWithPeersOut(
            edge=GraphEdgeOut.model_validate(edge),
            source_node=GraphNodeOut.model_validate(s),
            target_node=GraphNodeOut.model_validate(t),
        )

    out_wrapped = [w for e in outgoing if (w := wrap_edge(e)) is not None]
    in_wrapped = [w for e in incoming if (w := wrap_edge(e)) is not None]

    asset_types = {"asset", "repository", "sensitive_resource"}
    associated_assets: list[GraphNodeOut] = []
    related_vulns: list[GraphNodeOut] = []
    seen_peers: set[uuid.UUID] = set()
    for peer_id in peer_ids:
        if peer_id == node.id or peer_id in seen_peers:
            continue
        seen_peers.add(peer_id)
        peer = nodes_by_id.get(peer_id)
        if peer is None:
            continue
        if peer.entity_type in asset_types:
            associated_assets.append(GraphNodeOut.model_validate(peer))
        elif peer.entity_type == "vulnerability":
            related_vulns.append(GraphNodeOut.model_validate(peer))

    return GraphNodeDetailResponse(
        node=GraphNodeOut.model_validate(node),
        in_degree=len(in_wrapped),
        out_degree=len(out_wrapped),
        total_degree=len(in_wrapped) + len(out_wrapped),
        outgoing_edges=out_wrapped,
        incoming_edges=in_wrapped,
        associated_assets=associated_assets,
        related_vulnerabilities=related_vulns,
    )


def list_graph_edges(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    relationship_type: str | None = None,
    classification: str | None = None,
    source_node_id: uuid.UUID | None = None,
    target_node_id: uuid.UUID | None = None,
    page: int = 1,
    page_size: int = 25,
) -> GraphEdgeListResponse:
    filters = [GraphEdge.workspace_id == workspace_id, GraphEdge.is_active.is_(True)]
    if relationship_type:
        filters.append(GraphEdge.relationship_type == relationship_type)
    if classification:
        filters.append(GraphEdge.classification == classification)
    if source_node_id is not None:
        filters.append(GraphEdge.source_node_id == source_node_id)
    if target_node_id is not None:
        filters.append(GraphEdge.target_node_id == target_node_id)

    total = db.scalar(select(func.count()).select_from(GraphEdge).where(*filters)) or 0
    rows = db.scalars(
        select(GraphEdge)
        .where(*filters)
        .order_by(GraphEdge.last_observed_at.desc(), GraphEdge.relationship_type.asc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return GraphEdgeListResponse(
        items=[GraphEdgeOut.model_validate(r) for r in rows],
        total=int(total),
        page=page,
        page_size=page_size,
    )


def get_graph_edge_detail(
    db: Session, *, workspace_id: uuid.UUID, edge_id: uuid.UUID
) -> GraphEdgeWithPeersOut:
    edge = _get_edge_or_404(db, workspace_id=workspace_id, edge_id=edge_id)
    src = _get_node_or_404(db, workspace_id=workspace_id, node_id=edge.source_node_id)
    tgt = _get_node_or_404(db, workspace_id=workspace_id, node_id=edge.target_node_id)
    return GraphEdgeWithPeersOut(
        edge=GraphEdgeOut.model_validate(edge),
        source_node=GraphNodeOut.model_validate(src),
        target_node=GraphNodeOut.model_validate(tgt),
    )


def get_graph_visualization(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    entity_types: list[str] | None = None,
    relationship_types: list[str] | None = None,
    classification: str | None = None,
    search: str | None = None,
    limit: int = 250,
) -> GraphVisualizationResponse:
    node_filters = [GraphNode.workspace_id == workspace_id, GraphNode.is_active.is_(True)]
    if entity_types:
        node_filters.append(GraphNode.entity_type.in_(entity_types))
    if search and search.strip():
        term = f"%{search.strip()}%"
        node_filters.append(GraphNode.display_name.ilike(term))

    total_matching = (
        db.scalar(select(func.count()).select_from(GraphNode).where(*node_filters)) or 0
    )
    nodes = db.scalars(
        select(GraphNode)
        .where(*node_filters)
        .order_by(GraphNode.entity_type.asc(), GraphNode.display_name.asc())
        .limit(limit)
    ).all()
    node_ids = [n.id for n in nodes]
    if not node_ids:
        return GraphVisualizationResponse(
            total_matching_nodes=int(total_matching),
            truncated=False,
            nodes=[],
            edges=[],
        )

    edge_filters = [
        GraphEdge.workspace_id == workspace_id,
        GraphEdge.is_active.is_(True),
        GraphEdge.source_node_id.in_(node_ids),
        GraphEdge.target_node_id.in_(node_ids),
    ]
    if relationship_types:
        edge_filters.append(GraphEdge.relationship_type.in_(relationship_types))
    if classification:
        edge_filters.append(GraphEdge.classification == classification)

    edges = db.scalars(select(GraphEdge).where(*edge_filters).limit(limit * 4)).all()
    return GraphVisualizationResponse(
        total_matching_nodes=int(total_matching),
        truncated=int(total_matching) > len(nodes),
        nodes=[GraphNodeOut.model_validate(n) for n in nodes],
        edges=[GraphEdgeOut.model_validate(e) for e in edges],
    )


def get_node_neighborhood(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    node_id: uuid.UUID,
    depth: int = 1,
    limit: int = 150,
) -> GraphNeighborhoodResponse:
    root = _get_node_or_404(db, workspace_id=workspace_id, node_id=node_id)
    graph, node_map, edges = build_workspace_nx_graph(db, workspace_id=workspace_id)
    distances, kept_nodes, kept_edges, truncated = extract_k_hop_neighborhood(
        graph,
        node_map,
        edges,
        root_node_id=root.id,
        depth=depth,
        limit=limit,
    )
    return GraphNeighborhoodResponse(
        root_node=GraphNodeOut.model_validate(root),
        depth=depth,
        truncated=truncated,
        nodes=[
            GraphNeighborhoodNodeOut(
                node=GraphNodeOut.model_validate(n),
                hop_distance=distances[str(n.id)],
            )
            for n in kept_nodes
        ],
        edges=[GraphEdgeOut.model_validate(e) for e in kept_edges],
    )


def lookup_entity_relationships(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    entity_type: str,
    source_id: str,
) -> EntityRelationshipsResponse:
    nodes = db.scalars(
        select(GraphNode).where(
            GraphNode.workspace_id == workspace_id,
            GraphNode.entity_type == entity_type,
            GraphNode.source_id == source_id,
            GraphNode.is_active.is_(True),
        )
    ).all()
    if not nodes:
        raise AppError(
            "Entity not found in workspace graph.",
            code="graph_entity_not_found",
            status_code=404,
        )

    node_ids = [n.id for n in nodes]
    edges = db.scalars(
        select(GraphEdge).where(
            GraphEdge.workspace_id == workspace_id,
            GraphEdge.is_active.is_(True),
            or_(GraphEdge.source_node_id.in_(node_ids), GraphEdge.target_node_id.in_(node_ids)),
        )
    ).all()

    peer_ids = set(node_ids)
    for e in edges:
        peer_ids.add(e.source_node_id)
        peer_ids.add(e.target_node_id)
    peers = {
        n.id: n
        for n in db.scalars(
            select(GraphNode).where(
                GraphNode.workspace_id == workspace_id,
                GraphNode.id.in_(peer_ids),
                GraphNode.is_active.is_(True),
            )
        ).all()
    }

    wrapped: list[GraphEdgeWithPeersOut] = []
    for e in edges:
        src = peers.get(e.source_node_id)
        tgt = peers.get(e.target_node_id)
        if src and tgt:
            wrapped.append(
                GraphEdgeWithPeersOut(
                    edge=GraphEdgeOut.model_validate(e),
                    source_node=GraphNodeOut.model_validate(src),
                    target_node=GraphNodeOut.model_validate(tgt),
                )
            )

    return EntityRelationshipsResponse(
        entity_type=entity_type,
        source_id=source_id,
        nodes=[GraphNodeOut.model_validate(n) for n in nodes],
        edges=wrapped,
    )


def get_centrality_analytics(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    top_k: int = 25,
    entity_type: str | None = None,
) -> CentralityAnalyticsResponse:
    graph, node_map, _ = build_workspace_nx_graph(db, workspace_id=workspace_id)
    return CentralityAnalyticsResponse(
        **compute_centrality_analytics(graph, node_map, top_k=top_k, entity_type=entity_type)
    )


def get_components_analytics(
    db: Session, *, workspace_id: uuid.UUID, limit: int = 20
) -> ConnectedComponentsResponse:
    graph, node_map, _ = build_workspace_nx_graph(db, workspace_id=workspace_id)
    return ConnectedComponentsResponse(**compute_connected_components(graph, node_map, limit=limit))


def get_node_blast_radius(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    node_id: uuid.UUID,
    max_hops: int = 3,
) -> BlastRadiusResponse:
    node = _get_node_or_404(db, workspace_id=workspace_id, node_id=node_id)
    graph, node_map, _ = build_workspace_nx_graph(db, workspace_id=workspace_id)
    return BlastRadiusResponse(
        **compute_blast_radius(graph, node_map, root_node_id=node.id, max_hops=max_hops)
    )


def list_graph_sync_runs(
    db: Session, *, workspace_id: uuid.UUID, limit: int = 15
) -> list[GraphSyncRunOut]:
    rows = db.scalars(
        select(GraphSyncRun)
        .where(GraphSyncRun.workspace_id == workspace_id)
        .order_by(GraphSyncRun.created_at.desc())
        .limit(limit)
    ).all()
    return [GraphSyncRunOut.model_validate(r) for r in rows]


def trigger_graph_sync(
    db: Session,
    *,
    workspace_id: uuid.UUID,
    actor: User,
    payload: GraphSyncRequest,
    ip_address: str | None = None,
) -> GraphSyncRunOut:
    sync_run = GraphSyncRun(
        workspace_id=workspace_id,
        triggered_by=actor.id,
        status="queued",
    )
    db.add(sync_run)
    db.flush()

    record_audit_event(
        db,
        action="graph.sync_requested",
        resource_type="graph_sync_run",
        resource_id=str(sync_run.id),
        outcome="success",
        workspace_id=workspace_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        metadata={"execute_async": payload.execute_async},
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(sync_run)

    if payload.execute_async:
        try:
            celery_app.send_task("aegisgraph.run_graph_sync", args=[str(sync_run.id)])
            return GraphSyncRunOut.model_validate(sync_run)
        except Exception as exc:  # noqa: BLE001
            sync_run.status = "failed"
            sync_run.error_message = f"Failed to enqueue graph sync task: {type(exc).__name__}"
            db.commit()
            raise AppError(
                "Unable to enqueue graph synchronization task.",
                code="graph_sync_dispatch_failed",
                status_code=503,
            ) from exc

    completed = sync_workspace_graph(
        db,
        workspace_id=workspace_id,
        triggered_by=actor.id,
        sync_run=sync_run,
    )
    return GraphSyncRunOut.model_validate(completed)
