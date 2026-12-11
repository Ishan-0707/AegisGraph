"""Deterministic, bounded NetworkX graph construction and analytics."""

import uuid
from collections import Counter
from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.modules.graph.models import GraphEdge, GraphNode


def build_workspace_nx_graph(
    db: Session,
    *,
    workspace_id: uuid.UUID,
) -> tuple[nx.DiGraph, dict[str, GraphNode], list[GraphEdge]]:
    """Load active workspace nodes and edges into a NetworkX DiGraph."""
    nodes = list(
        db.scalars(
            select(GraphNode).where(
                GraphNode.workspace_id == workspace_id,
                GraphNode.is_active.is_(True),
            )
        ).all()
    )
    node_map: dict[str, GraphNode] = {str(n.id): n for n in nodes}

    edges = list(
        db.scalars(
            select(GraphEdge).where(
                GraphEdge.workspace_id == workspace_id,
                GraphEdge.is_active.is_(True),
            )
        ).all()
    )

    graph = nx.DiGraph()
    for n in nodes:
        graph.add_node(
            str(n.id),
            entity_type=n.entity_type,
            display_name=n.display_name,
            source_table=n.source_table,
            source_id=n.source_id,
        )

    valid_edges: list[GraphEdge] = []
    for e in edges:
        src = str(e.source_node_id)
        tgt = str(e.target_node_id)
        if src in node_map and tgt in node_map:
            valid_edges.append(e)
            graph.add_edge(
                src,
                tgt,
                edge_id=str(e.id),
                relationship_type=e.relationship_type,
                classification=e.classification,
                confidence=e.confidence,
            )

    return graph, node_map, valid_edges


def compute_graph_overview(
    graph: nx.DiGraph,
    node_map: dict[str, GraphNode],
    edges: list[GraphEdge],
) -> dict[str, Any]:
    """Compute structural graph summary metrics with safe empty-graph handling."""
    node_count = graph.number_of_nodes()
    edge_count = graph.number_of_edges()

    entity_counts = Counter(n.entity_type for n in node_map.values())
    rel_counts = Counter(e.relationship_type for e in edges)
    class_counts = Counter(e.classification for e in edges)

    component_count = nx.number_weakly_connected_components(graph) if node_count > 0 else 0
    density = round(float(nx.density(graph)), 6) if node_count > 1 else 0.0
    isolated_count = len(list(nx.isolates(graph))) if node_count > 0 else 0

    asset_types = {"asset", "repository", "sensitive_resource"}
    asset_rel_count = sum(
        1
        for e in edges
        if node_map[str(e.source_node_id)].entity_type in asset_types
        or node_map[str(e.target_node_id)].entity_type in asset_types
    )
    vuln_exposure_count = sum(
        1
        for e in edges
        if e.relationship_type in ("HAS_VULNERABILITY", "AFFECTED_BY")
    )

    return {
        "total_nodes": node_count,
        "total_edges": edge_count,
        "by_entity_type": dict(sorted(entity_counts.items())),
        "by_relationship_type": dict(sorted(rel_counts.items())),
        "by_classification": {
            "observed": class_counts.get("observed", 0),
            "inferred": class_counts.get("inferred", 0),
        },
        "connected_components": component_count,
        "isolated_nodes": isolated_count,
        "density": density,
        "asset_relationship_count": asset_rel_count,
        "vulnerability_exposure_edges": vuln_exposure_count,
        "methodology_notes": [
            "Structural counts and density derive strictly from active workspace graph records.",
            "Observed relationships come directly from persisted Phase 2-4 facts; inferred links "
            "carry explicit confidence bounds.",
        ],
    }


def compute_centrality_analytics(
    graph: nx.DiGraph,
    node_map: dict[str, GraphNode],
    *,
    top_k: int = 25,
    entity_type: str | None = None,
) -> dict[str, Any]:
    """Compute bounded deterministic degree and betweenness centrality rankings."""
    total_nodes = graph.number_of_nodes()
    if total_nodes == 0:
        return {
            "total_nodes_evaluated": 0,
            "sampled_betweenness_k": None,
            "items": [],
            "methodology_notes": [
                "Workspace graph is empty; run graph synchronization after adding assets/scans."
            ],
        }

    deg_cent = nx.degree_centrality(graph)
    sample_k = min(total_nodes, 100) if total_nodes > 100 else None
    btw_cent = nx.betweenness_centrality(graph, k=sample_k, normalized=True, seed=42)

    items: list[dict[str, Any]] = []
    for nid, node in node_map.items():
        if entity_type and node.entity_type != entity_type:
            continue
        in_deg = int(graph.in_degree(nid))
        out_deg = int(graph.out_degree(nid))
        items.append(
            {
                "node_id": uuid.UUID(nid),
                "display_name": node.display_name,
                "entity_type": node.entity_type,
                "source_table": node.source_table,
                "source_id": node.source_id,
                "in_degree": in_deg,
                "out_degree": out_deg,
                "total_degree": in_deg + out_deg,
                "degree_centrality": round(float(deg_cent.get(nid, 0.0)), 6),
                "betweenness_centrality": round(float(btw_cent.get(nid, 0.0)), 6),
            }
        )

    items.sort(
        key=lambda r: (
            -r["total_degree"],
            -r["betweenness_centrality"],
            r["display_name"].lower(),
            str(r["node_id"]),
        )
    )

    return {
        "total_nodes_evaluated": total_nodes,
        "sampled_betweenness_k": sample_k,
        "items": items[:top_k],
        "methodology_notes": [
            "Degree centrality measures direct neighborhood size; hub nodes (e.g. Workspace root) "
            "naturally score high regardless of vulnerability severity.",
            "Betweenness centrality measures structural bridge frequency across shortest paths "
            "(deterministically sampled at k=100 for graphs exceeding 100 nodes).",
            "Structural centrality does not compute exploitability or weighted attack risk "
            "(Phase 6).",
        ],
    }


def compute_connected_components(
    graph: nx.DiGraph,
    node_map: dict[str, GraphNode],
    *,
    limit: int = 20,
) -> dict[str, Any]:
    """Summarize weakly connected components cleanly ordered by component size."""
    if graph.number_of_nodes() == 0:
        return {"total_components": 0, "items": []}

    raw_comps = sorted(
        nx.weakly_connected_components(graph),
        key=lambda comp: (-len(comp), min(str(x) for x in comp)),
    )
    items: list[dict[str, Any]] = []
    for idx, comp in enumerate(raw_comps[:limit], start=1):
        sub = graph.subgraph(comp)
        types = Counter(node_map[nid].entity_type for nid in comp if nid in node_map)
        sorted_nodes = sorted(
            (node_map[nid] for nid in comp if nid in node_map),
            key=lambda n: (-int(sub.degree(str(n.id))), n.display_name.lower()),
        )
        items.append(
            {
                "component_index": idx,
                "node_count": sub.number_of_nodes(),
                "edge_count": sub.number_of_edges(),
                "density": round(float(nx.density(sub)), 6) if sub.number_of_nodes() > 1 else 0.0,
                "by_entity_type": dict(sorted(types.items())),
                "sample_nodes": [
                    {
                        "id": n.id,
                        "display_name": n.display_name,
                        "entity_type": n.entity_type,
                    }
                    for n in sorted_nodes[:8]
                ],
            }
        )

    return {"total_components": len(raw_comps), "items": items}


def extract_k_hop_neighborhood(
    graph: nx.DiGraph,
    node_map: dict[str, GraphNode],
    edges: list[GraphEdge],
    *,
    root_node_id: uuid.UUID,
    depth: int = 1,
    limit: int = 150,
) -> tuple[dict[str, int], list[GraphNode], list[GraphEdge], bool]:
    """Return bounded k-hop undirected neighborhood (distances, nodes, edges, truncated)."""
    root_str = str(root_node_id)
    if root_str not in node_map:
        return {}, [], [], False

    undirected = graph.to_undirected(as_view=True)
    distances: dict[str, int] = {root_str: 0}
    ordered_ids: list[str] = [root_str]
    truncated = False

    for hop_idx, layer in enumerate(nx.bfs_layers(undirected, root_str)):
        if hop_idx == 0:
            continue
        if hop_idx > depth:
            break
        for nid in sorted(layer, key=lambda x: (node_map[x].display_name.lower(), x)):
            if len(ordered_ids) >= limit:
                truncated = True
                break
            if nid not in distances:
                distances[nid] = hop_idx
                ordered_ids.append(nid)
        if truncated:
            break

    keep_set = set(ordered_ids)
    kept_nodes = [node_map[nid] for nid in ordered_ids]
    kept_edges = [
        e for e in edges if str(e.source_node_id) in keep_set and str(e.target_node_id) in keep_set
    ]
    return distances, kept_nodes, kept_edges, truncated


def compute_blast_radius(
    graph: nx.DiGraph,
    node_map: dict[str, GraphNode],
    *,
    root_node_id: uuid.UUID,
    max_hops: int = 3,
) -> dict[str, Any]:
    """Compute bounded structural downstream blast radius for a graph node."""
    root_str = str(root_node_id)
    root = node_map[root_str]

    lengths = nx.single_source_shortest_path_length(graph, root_str, cutoff=max_hops)
    downstream_ids = [nid for nid, dist in lengths.items() if dist > 0]
    direct_count = sum(1 for nid, dist in lengths.items() if dist == 1)
    multi_hop_count = sum(1 for nid, dist in lengths.items() if dist >= 2)

    by_type = Counter(node_map[nid].entity_type for nid in downstream_ids if nid in node_map)
    sample_targets = sorted(
        (node_map[nid] for nid in downstream_ids if nid in node_map),
        key=lambda n: (lengths[str(n.id)], n.entity_type, n.display_name.lower()),
    )[:25]

    return {
        "root_node_id": root.id,
        "root_display_name": root.display_name,
        "root_entity_type": root.entity_type,
        "max_hops": max_hops,
        "in_degree": int(graph.in_degree(root_str)),
        "out_degree": int(graph.out_degree(root_str)),
        "direct_neighbors_count": direct_count,
        "multi_hop_reachable_count": multi_hop_count,
        "total_reachable_nodes": len(downstream_ids),
        "reachable_by_entity_type": dict(sorted(by_type.items())),
        "sample_reachable_nodes": [
            {
                "id": n.id,
                "display_name": n.display_name,
                "entity_type": n.entity_type,
                "hop_distance": lengths[str(n.id)],
            }
            for n in sample_targets
        ],
        "limitation_notice": (
            "Structural reachability over directed active relationships up to max_hops; "
            "weighted exploitability and attack-path risk scoring belong to Phase 6."
        ),
    }
