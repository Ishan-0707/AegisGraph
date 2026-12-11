"""Unit tests for NetworkX graph analytics: empty, disconnected, k-hop, centrality, blast radius."""

import uuid
from datetime import UTC, datetime

import networkx as nx

from app.modules.graph.analytics import (
    compute_blast_radius,
    compute_centrality_analytics,
    compute_connected_components,
    compute_graph_overview,
    extract_k_hop_neighborhood,
)
from app.modules.graph.models import GraphEdge, GraphNode


def _make_node(ws_id: uuid.UUID, name: str, etype: str) -> GraphNode:
    now = datetime.now(UTC)
    return GraphNode(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        node_key=f"{etype}:{name}",
        entity_type=etype,
        display_name=name,
        source_table="assets",
        source_id=str(uuid.uuid4()),
        attributes_json={},
        provenance_json={},
        is_active=True,
        created_at=now,
        updated_at=now,
    )


def _make_edge(
    ws_id: uuid.UUID,
    src: GraphNode,
    tgt: GraphNode,
    rel: str,
    classification: str = "observed",
) -> GraphEdge:
    now = datetime.now(UTC)
    return GraphEdge(
        id=uuid.uuid4(),
        workspace_id=ws_id,
        source_node_id=src.id,
        target_node_id=tgt.id,
        relationship_type=rel,
        classification=classification,
        confidence=1.0 if classification == "observed" else 0.85,
        provenance_source="test_fixture",
        evidence_ref="fixture:1",
        metadata_json={},
        is_active=True,
        first_observed_at=now,
        last_observed_at=now,
        created_at=now,
        updated_at=now,
    )


def _build_nx(
    nodes: list[GraphNode],
    edges: list[GraphEdge],
) -> tuple[nx.DiGraph, dict[str, GraphNode]]:
    g = nx.DiGraph()
    node_map = {str(n.id): n for n in nodes}
    for n in nodes:
        g.add_node(str(n.id), entity_type=n.entity_type, display_name=n.display_name)
    for e in edges:
        g.add_edge(
            str(e.source_node_id),
            str(e.target_node_id),
            relationship_type=e.relationship_type,
        )
    return g, node_map


def test_empty_graph_analytics_handles_zero_nodes_safely() -> None:
    empty = nx.DiGraph()
    ov = compute_graph_overview(empty, {}, [])
    assert ov["total_nodes"] == 0
    assert ov["total_edges"] == 0
    assert ov["density"] == 0.0
    assert ov["connected_components"] == 0

    cent = compute_centrality_analytics(empty, {})
    assert cent["total_nodes_evaluated"] == 0
    assert cent["items"] == []

    comps = compute_connected_components(empty, {})
    assert comps["total_components"] == 0
    assert comps["items"] == []


def test_disconnected_components_centrality_khop_and_blast_radius() -> None:
    ws_id = uuid.uuid4()
    api = _make_node(ws_id, "api-gateway", "asset")
    pkg = _make_node(ws_id, "log4j-core@2.14.1", "software_package")
    cve = _make_node(ws_id, "CVE-2021-44228", "vulnerability")
    fnd = _make_node(ws_id, "trivy:CVE-2021-44228", "finding")

    # Second disconnected cluster
    db_srv = _make_node(ws_id, "isolated-db", "sensitive_resource")
    net = _make_node(ws_id, "10.0.0.5", "network_address")

    nodes = [api, pkg, cve, fnd, db_srv, net]
    edges = [
        _make_edge(ws_id, api, pkg, "RUNS_PACKAGE"),
        _make_edge(ws_id, pkg, cve, "AFFECTED_BY"),
        _make_edge(ws_id, api, cve, "HAS_VULNERABILITY"),
        _make_edge(ws_id, cve, fnd, "ASSOCIATED_WITH", classification="inferred"),
        _make_edge(ws_id, db_srv, net, "ASSOCIATED_WITH"),
    ]
    g, node_map = _build_nx(nodes, edges)

    ov = compute_graph_overview(g, node_map, edges)
    assert ov["total_nodes"] == 6
    assert ov["total_edges"] == 5
    assert ov["connected_components"] == 2
    assert ov["by_classification"] == {"observed": 4, "inferred": 1}
    assert ov["vulnerability_exposure_edges"] == 2

    # Centrality ranks bridge nodes deterministically
    cent = compute_centrality_analytics(g, node_map, top_k=10)
    assert cent["total_nodes_evaluated"] == 6
    top_ids = {row["node_id"] for row in cent["items"][:3]}
    assert api.id in top_ids
    assert cve.id in top_ids
    assert len(cent["methodology_notes"]) >= 2

    # Components ordered descending by size
    comps = compute_connected_components(g, node_map)
    assert comps["total_components"] == 2
    assert comps["items"][0]["node_count"] == 4
    assert comps["items"][1]["node_count"] == 2

    # K-hop bounded neighborhood (depth=1 vs depth=2 + truncation limit)
    dist1, kept1, _edges1, trunc1 = extract_k_hop_neighborhood(
        g, node_map, edges, root_node_id=api.id, depth=1, limit=50
    )
    assert trunc1 is False
    assert dist1[str(api.id)] == 0
    assert dist1[str(pkg.id)] == 1
    assert str(fnd.id) not in dist1  # fnd is 2 hops from api

    _, kept_lim, _, trunc_lim = extract_k_hop_neighborhood(
        g, node_map, edges, root_node_id=api.id, depth=3, limit=2
    )
    assert trunc_lim is True
    assert len(kept_lim) == 2

    # Blast radius from api reaches pkg, cve, fnd (3 nodes across 2 hops), never isolated db_srv
    blast = compute_blast_radius(g, node_map, root_node_id=api.id, max_hops=3)
    assert blast["total_reachable_nodes"] == 3
    assert blast["direct_neighbors_count"] == 2
    assert blast["multi_hop_reachable_count"] == 1
    assert "Phase 6" in blast["limitation_notice"]
