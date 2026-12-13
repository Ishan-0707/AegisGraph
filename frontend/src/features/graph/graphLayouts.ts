import type { GraphEdge, GraphNode, GraphNodeType } from "@/lib/api/graph";
import type { AttackPathDetail } from "@/lib/api/attackPaths";

export type GraphLayoutName = "semantic" | "layered" | "cose" | "concentric";

export type GraphExplorerMode =
  | "overview"
  | "attack_path"
  | "asset_relationships"
  | "threat_intel"
  | "investigation_context";

export type SeverityFilter = "all" | "critical" | "high_plus" | "medium_plus";

export type RiskTier = "critical" | "high" | "medium" | "low" | "info";

export interface NodeVisualMeta {
  conciseLabel: string;
  fullLabel: string;
  riskTier: RiskTier;
  riskScore: number;
  size: number;
  borderColor: string;
  borderWidth: number;
  fillColor: string;
  shape: string;
  isCrownJewel: boolean;
  isEntryPoint: boolean;
  isKev: boolean;
  badgeText: string | null;
}

export const ENTITY_COLOR_MAP: Record<GraphNodeType, string> = {
  asset: "#4bc696",
  repository: "#69c69d",
  sensitive_resource: "#c5a96f",
  user: "#d0ddd4",
  identity: "#b9c9bf",
  network_address: "#7d9ca0",
  software_package: "#80b69d",
  vulnerability: "#d89c61",
  finding: "#c5a96f",
  detection: "#df7068",
  workspace: "#70b998",
};

export const ENTITY_SHAPE_MAP: Record<GraphNodeType, string> = {
  asset: "round-rectangle",
  repository: "round-rectangle",
  sensitive_resource: "hexagon",
  user: "ellipse",
  identity: "ellipse",
  network_address: "diamond",
  software_package: "round-tag",
  vulnerability: "triangle",
  finding: "vee",
  detection: "star",
  workspace: "octagon",
};

const RISK_BORDER_COLORS: Record<RiskTier, string> = {
  critical: "#e16f67",
  high: "#d89c61",
  medium: "#d3b36e",
  low: "#70b998",
  info: "#7d9ca0",
};

/**
 * Intelligently compact entity display names so canvas labels stay readable
 * while preserving exact identifiers (CVE IDs, hostnames, short package tags).
 */
export function formatConciseNodeLabel(node: GraphNode): string {
  const raw = (node.display_name || node.node_key || "entity").trim();

  if (node.entity_type === "vulnerability") {
    const cve =
      typeof node.attributes_json?.primary_cve_id === "string"
        ? node.attributes_json.primary_cve_id.trim()
        : "";
    if (cve) return cve;
    const match = raw.match(/CVE-\d{4}-\d{4,7}/i);
    if (match) return match[0].toUpperCase();
  }

  if (node.entity_type === "repository") {
    const cleaned = raw.replace(/^https?:\/\//i, "").replace(/\.git$/i, "");
    const parts = cleaned.split("/").filter(Boolean);
    const tail = parts.length >= 2 ? `${parts[parts.length - 2]}/${parts[parts.length - 1]}` : cleaned;
    return tail.length > 22 ? `${tail.slice(0, 19)}...` : tail;
  }

  if (node.entity_type === "finding") {
    const scanner =
      typeof node.attributes_json?.source_scanner === "string"
        ? node.attributes_json.source_scanner
        : "";
    const stripped = raw.replace(/^(semgrep|trivy|osv-scanner|osv):\s*/i, "");
    const candidate = scanner ? `${scanner}: ${stripped}` : stripped;
    return candidate.length > 21 ? `${candidate.slice(0, 18)}...` : candidate;
  }

  if (node.entity_type === "software_package") {
    const atIdx = raw.lastIndexOf("@");
    if (atIdx > 0 && raw.length > 21) {
      const pkg = raw.slice(0, atIdx);
      const ver = raw.slice(atIdx + 1);
      const shortPkg = pkg.length > 13 ? `${pkg.slice(0, 12)}…` : pkg;
      const shortVer = ver.length > 6 ? `${ver.slice(0, 5)}…` : ver;
      return `${shortPkg}@${shortVer}`;
    }
  }

  if (raw.length <= 20) return raw;
  return `${raw.slice(0, 17)}...`;
}

export function deriveNodeRisk(
  node: GraphNode,
  degree = 0,
  context?: {
    crownJewelNodeIds?: Set<string>;
    entryPointNodeIds?: Set<string>;
    activePathNodeIds?: Set<string>;
  },
): NodeVisualMeta {
  const attrs = node.attributes_json ?? {};
  const priorityLevel = String(attrs.priority_level ?? "").toLowerCase();
  const severityAttr = String(attrs.severity ?? "").toLowerCase();
  const criticality = String(attrs.criticality ?? "").toLowerCase();
  const env = String(attrs.environment ?? "").toLowerCase();
  const isKev = Boolean(attrs.is_kev);
  const aegisRisk = typeof attrs.aegis_risk_score === "number" ? attrs.aegis_risk_score : 0;
  const priorityScore = typeof attrs.priority_score === "number" ? attrs.priority_score : 0;
  const cvssScore = typeof attrs.cvss_score === "number" ? attrs.cvss_score : 0;

  const isCrownJewel =
    Boolean(context?.crownJewelNodeIds?.has(node.id)) ||
    node.entity_type === "sensitive_resource";
  const isEntryPoint = Boolean(context?.entryPointNodeIds?.has(node.id));
  const onActivePath = Boolean(context?.activePathNodeIds?.has(node.id));

  let riskTier: RiskTier = "info";
  let riskScore = Math.min(20, degree * 2);

  if (isKev || priorityLevel === "critical" || severityAttr === "critical" || aegisRisk >= 80) {
    riskTier = "critical";
    riskScore = Math.max(90, priorityScore || aegisRisk || cvssScore * 10 || 92);
  } else if (
    priorityLevel === "high" ||
    severityAttr === "high" ||
    criticality === "critical" ||
    aegisRisk >= 60
  ) {
    riskTier = "high";
    riskScore = Math.max(70, priorityScore || aegisRisk || cvssScore * 10 || 74);
  } else if (
    priorityLevel === "medium" ||
    severityAttr === "medium" ||
    criticality === "high" ||
    env === "production"
  ) {
    riskTier = "medium";
    riskScore = Math.max(45, priorityScore || aegisRisk || 50);
  } else if (priorityLevel === "low" || severityAttr === "low" || criticality === "medium") {
    riskTier = "low";
    riskScore = Math.max(25, priorityScore || 25);
  }

  let baseSize = 28;
  switch (node.entity_type) {
    case "sensitive_resource":
      baseSize = 46;
      break;
    case "asset":
      baseSize = criticality === "critical" ? 44 : criticality === "high" ? 40 : 36;
      break;
    case "repository":
      baseSize = 36;
      break;
    case "vulnerability":
      baseSize = isKev || riskTier === "critical" ? 40 : riskTier === "high" ? 36 : 31;
      break;
    case "detection":
      baseSize = riskTier === "critical" ? 40 : 35;
      break;
    case "network_address":
      baseSize = 31;
      break;
    case "user":
    case "identity":
      baseSize = 30;
      break;
    case "workspace":
      baseSize = 34;
      break;
    case "software_package":
    case "finding":
    default:
      baseSize = 27;
      break;
  }

  const degreeBoost = Math.min(8, Math.floor(degree / 3) * 2);
  const crownBoost = isCrownJewel ? 4 : 0;
  const pathBoost = onActivePath ? 4 : 0;
  const size = Math.min(54, baseSize + degreeBoost + crownBoost + pathBoost);

  let borderColor = RISK_BORDER_COLORS[riskTier];
  let borderWidth = riskTier === "info" ? 1.5 : 2.5;
  if (isCrownJewel) {
    borderColor = "#e16f67";
    borderWidth = 3.5;
  } else if (isEntryPoint) {
    borderColor = "#70b998";
    borderWidth = 3;
  } else if (isKev) {
    borderColor = "#e16f67";
    borderWidth = 3;
  }

  let badgeText: string | null = null;
  if (isCrownJewel) badgeText = "Crown Jewel";
  else if (isEntryPoint) badgeText = "Entry Point";
  else if (isKev) badgeText = "CISA KEV";
  else if (riskTier === "critical") badgeText = "Critical";
  else if (riskTier === "high") badgeText = "High";

  return {
    conciseLabel: formatConciseNodeLabel(node),
    fullLabel: node.display_name,
    riskTier,
    riskScore,
    size,
    borderColor,
    borderWidth,
    fillColor: ENTITY_COLOR_MAP[node.entity_type] || "#4bc696",
    shape: ENTITY_SHAPE_MAP[node.entity_type] || "ellipse",
    isCrownJewel,
    isEntryPoint,
    isKev,
    badgeText,
  };
}

export function nodeMatchesSeverityFilter(meta: NodeVisualMeta, filter: SeverityFilter): boolean {
  if (filter === "all") return true;
  if (filter === "critical") return meta.riskTier === "critical" || meta.isKev || meta.isCrownJewel;
  if (filter === "high_plus") {
    return (
      meta.riskTier === "critical" ||
      meta.riskTier === "high" ||
      meta.isKev ||
      meta.isCrownJewel ||
      meta.isEntryPoint
    );
  }
  return meta.riskTier !== "info";
}

interface Point {
  x: number;
  y: number;
}

/**
 * Resolves 2D node+label bounding-box collisions deterministically so bottom-aligned
 * labels never stack on top of neighboring nodes or labels.
 */
export function resolveLabelAwareCollisions(
  positions: Map<string, Point>,
  nodeOrder: string[],
  minDx = 148,
  minDy = 92,
  iterations = 42,
): Map<string, Point> {
  const result = new Map<string, Point>();
  for (const id of nodeOrder) {
    const p = positions.get(id) ?? { x: 0, y: 0 };
    result.set(id, { x: p.x, y: p.y });
  }

  if (nodeOrder.length <= 1) return result;

  for (let iter = 0; iter < iterations; iter += 1) {
    let moved = false;
    for (let i = 0; i < nodeOrder.length; i += 1) {
      const idA = nodeOrder[i];
      const a = result.get(idA)!;
      for (let j = i + 1; j < nodeOrder.length; j += 1) {
        const idB = nodeOrder[j];
        const b = result.get(idB)!;

        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const overlapX = minDx - Math.abs(dx);
        const overlapY = minDy - Math.abs(dy);

        if (overlapX > 0 && overlapY > 0) {
          moved = true;
          if (Math.abs(dx) < 1e-3 && Math.abs(dy) < 1e-3) {
            const angle = ((i * 7 + j * 13) % 360) * (Math.PI / 180);
            a.x -= Math.cos(angle) * (minDx * 0.45);
            a.y -= Math.sin(angle) * (minDy * 0.45);
            b.x += Math.cos(angle) * (minDx * 0.45);
            b.y += Math.sin(angle) * (minDy * 0.45);
          } else if (overlapX / minDx < overlapY / minDy) {
            const signX = dx >= 0 ? 1 : -1;
            const push = (overlapX / 2) + 2;
            a.x -= signX * push;
            b.x += signX * push;
          } else {
            const signY = dy >= 0 ? 1 : -1;
            const push = (overlapY / 2) + 2;
            a.y -= signY * push;
            b.y += signY * push;
          }
        }
      }
    }
    if (!moved) break;
  }

  return result;
}

const LAYER_ORDER: Record<GraphNodeType, number> = {
  workspace: 0,
  user: 1,
  identity: 1,
  network_address: 1,
  asset: 2,
  repository: 2,
  software_package: 3,
  finding: 4,
  detection: 4,
  vulnerability: 4,
  sensitive_resource: 5,
};

/**
 * Semantic Constellation layout for Workspace Overview & Asset Relationships:
 * Places structural hubs (assets, sensitive_resources, repositories) along spacious
 * grid centroids and orbits connected dependencies cleanly around their parent hub.
 */
export function computeSemanticLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
  mode: GraphExplorerMode,
  activePath?: AttackPathDetail | null,
): Record<string, Point> {
  if (nodes.length === 0) return {};

  // Dedicated left-to-right kill-chain lane layout for Attack Path View
  if (mode === "attack_path" && activePath && activePath.steps.length > 0) {
    return computeAttackPathKillChainLayout(nodes, edges, activePath);
  }

  // Threat Intelligence mode uses clear layered columns (Threat -> Package -> Asset)
  if (mode === "threat_intel") {
    return computeLayeredFlowLayout(nodes, edges);
  }

  const adj = new Map<string, Set<string>>();
  for (const n of nodes) adj.set(n.id, new Set());
  for (const e of edges) {
    if (adj.has(e.source_node_id) && adj.has(e.target_node_id)) {
      adj.get(e.source_node_id)!.add(e.target_node_id);
      adj.get(e.target_node_id)!.add(e.source_node_id);
    }
  }

  const anchorTypes = new Set<GraphNodeType>([
    "asset",
    "sensitive_resource",
    "repository",
  ]);
  const anchors = nodes
    .filter((n) => anchorTypes.has(n.entity_type))
    .sort((a, b) => (adj.get(b.id)?.size ?? 0) - (adj.get(a.id)?.size ?? 0));

  const positions = new Map<string, Point>();
  const placed = new Set<string>();

  if (anchors.length > 0) {
    const cols = Math.max(1, Math.ceil(Math.sqrt(anchors.length * 1.35)));
    const cellW = 420;
    const cellH = 340;

    anchors.forEach((anchor, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      const offsetX = row % 2 === 1 ? cellW * 0.28 : 0;
      const cx = col * cellW + offsetX;
      const cy = row * cellH;
      positions.set(anchor.id, { x: cx, y: cy });
      placed.add(anchor.id);
    });

    // Place workspace node centered above anchors if visible
    const wsNodes = nodes.filter((n) => n.entity_type === "workspace");
    wsNodes.forEach((ws, i) => {
      const avgX =
        anchors.reduce((acc, a) => acc + (positions.get(a.id)?.x ?? 0), 0) /
        Math.max(1, anchors.length);
      positions.set(ws.id, { x: avgX + i * 180, y: -220 });
      placed.add(ws.id);
    });

    // Assign satellites to their highest-degree placed anchor
    const satellitesByAnchor = new Map<string, GraphNode[]>();
    const unattached: GraphNode[] = [];

    for (const node of nodes) {
      if (placed.has(node.id)) continue;
      const neighbors = Array.from(adj.get(node.id) ?? []);
      const parentAnchor = anchors.find((a) => neighbors.includes(a.id));
      if (parentAnchor) {
        const list = satellitesByAnchor.get(parentAnchor.id) ?? [];
        list.push(node);
        satellitesByAnchor.set(parentAnchor.id, list);
      } else {
        unattached.push(node);
      }
    }

    satellitesByAnchor.forEach((sats, anchorId) => {
      const center = positions.get(anchorId)!;
      sats.sort((a, b) => a.entity_type.localeCompare(b.entity_type));
      const count = sats.length;
      const radius = count <= 4 ? 145 : count <= 8 ? 175 : 210;
      sats.forEach((sat, idx) => {
        const angle = (2 * Math.PI * idx) / Math.max(1, count) - Math.PI / 2;
        positions.set(sat.id, {
          x: center.x + Math.cos(angle) * radius,
          y: center.y + Math.sin(angle) * radius,
        });
        placed.add(sat.id);
      });
    });

    // Place remaining unattached / secondary-hop nodes near any placed neighbor or in bottom band
    unattached.forEach((node, idx) => {
      const neighbors = Array.from(adj.get(node.id) ?? []);
      const placedNeighbor = neighbors.find((nid) => positions.has(nid));
      if (placedNeighbor) {
        const base = positions.get(placedNeighbor)!;
        const angle = ((idx * 137.5) % 360) * (Math.PI / 180);
        positions.set(node.id, {
          x: base.x + Math.cos(angle) * 155,
          y: base.y + Math.sin(angle) * 125,
        });
      } else {
        const row = Math.ceil(anchors.length / cols);
        positions.set(node.id, {
          x: (idx % Math.max(3, cols + 1)) * 180,
          y: row * cellH + Math.floor(idx / Math.max(3, cols + 1)) * 120,
        });
      }
      placed.add(node.id);
    });
  } else {
    return computeLayeredFlowLayout(nodes, edges);
  }

  const resolved = resolveLabelAwareCollisions(
    positions,
    nodes.map((n) => n.id),
    152,
    96,
    48,
  );
  return Object.fromEntries(resolved.entries());
}

/**
 * Layered topological flow layout with entity-tier columns and crossing minimization.
 */
export function computeLayeredFlowLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
): Record<string, Point> {
  if (nodes.length === 0) return {};

  const buckets = new Map<number, GraphNode[]>();
  for (const n of nodes) {
    const col = LAYER_ORDER[n.entity_type] ?? 3;
    const list = buckets.get(col) ?? [];
    list.push(n);
    buckets.set(col, list);
  }

  const colKeys = Array.from(buckets.keys()).sort((a, b) => a - b);
  const positions = new Map<string, Point>();
  const adj = new Map<string, Set<string>>();
  for (const n of nodes) adj.set(n.id, new Set());
  for (const e of edges) {
    if (adj.has(e.source_node_id) && adj.has(e.target_node_id)) {
      adj.get(e.source_node_id)!.add(e.target_node_id);
      adj.get(e.target_node_id)!.add(e.source_node_id);
    }
  }

  const colSpacing = 250;
  const rowSpacing = 108;

  colKeys.forEach((colKey, colIdx) => {
    const list = buckets.get(colKey) ?? [];
    list.sort((a, b) => {
      // Barycenter heuristic using already placed neighbors in earlier columns
      const neighborsA = Array.from(adj.get(a.id) ?? []).filter((id) => positions.has(id));
      const neighborsB = Array.from(adj.get(b.id) ?? []).filter((id) => positions.has(id));
      const avgYA = neighborsA.length
        ? neighborsA.reduce((s, id) => s + positions.get(id)!.y, 0) / neighborsA.length
        : 0;
      const avgYB = neighborsB.length
        ? neighborsB.reduce((s, id) => s + positions.get(id)!.y, 0) / neighborsB.length
        : 0;
      if (avgYA !== avgYB) return avgYA - avgYB;
      return a.display_name.localeCompare(b.display_name);
    });

    const totalHeight = (list.length - 1) * rowSpacing;
    list.forEach((n, rowIdx) => {
      positions.set(n.id, {
        x: colIdx * colSpacing,
        y: rowIdx * rowSpacing - totalHeight / 2,
      });
    });
  });

  const resolved = resolveLabelAwareCollisions(
    positions,
    nodes.map((n) => n.id),
    158,
    92,
    36,
  );
  return Object.fromEntries(resolved.entries());
}

/**
 * Deterministic Left-to-Right Kill-Chain layout for Attack Path View:
 * Places Entry Point -> Intermediate Pivots / Vulnerabilities -> Crown Jewel in crisp sequential steps.
 */
export function computeAttackPathKillChainLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
  activePath: AttackPathDetail,
): Record<string, Point> {
  const orderedChainIds: string[] = [];
  const pushUnique = (id: string | null | undefined) => {
    if (id && !orderedChainIds.includes(id)) orderedChainIds.push(id);
  };

  const sortedSteps = [...activePath.steps].sort((a, b) => a.step_order - b.step_order);
  for (const step of sortedSteps) {
    pushUnique(step.source_node_id);
    pushUnique(step.target_node_id);
  }
  pushUnique(activePath.entry_node_id);
  pushUnique(activePath.target_node_id);

  const positions = new Map<string, Point>();
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const stepSpacing = 240;

  orderedChainIds.forEach((id, idx) => {
    if (nodeMap.has(id)) {
      const waveY = idx % 2 === 0 ? 0 : idx % 4 === 1 ? -46 : 46;
      positions.set(id, { x: idx * stepSpacing, y: waveY });
    }
  });

  // Any contextual neighbors included in canvas go cleanly below/above the main spine
  const adj = new Map<string, Set<string>>();
  for (const n of nodes) adj.set(n.id, new Set());
  for (const e of edges) {
    if (adj.has(e.source_node_id) && adj.has(e.target_node_id)) {
      adj.get(e.source_node_id)!.add(e.target_node_id);
      adj.get(e.target_node_id)!.add(e.source_node_id);
    }
  }

  let extraIdx = 0;
  for (const n of nodes) {
    if (positions.has(n.id)) continue;
    const anchorId = Array.from(adj.get(n.id) ?? []).find((id) => positions.has(id));
    if (anchorId) {
      const anchorPos = positions.get(anchorId)!;
      const lane = extraIdx % 2 === 0 ? 155 : -155;
      const xShift = ((extraIdx % 3) - 1) * 125;
      positions.set(n.id, { x: anchorPos.x + xShift, y: anchorPos.y + lane });
    } else {
      positions.set(n.id, { x: (extraIdx % 5) * 190, y: 240 + Math.floor(extraIdx / 5) * 105 });
    }
    extraIdx += 1;
  }

  const resolved = resolveLabelAwareCollisions(
    positions,
    nodes.map((n) => n.id),
    158,
    98,
    40,
  );
  return Object.fromEntries(resolved.entries());
}

/**
 * Risk-Concentric Ring layout: places highest-risk / crown-jewel / central nodes near
 * the inner focal rings and peripheral low-degree leaves on spacious outer rings.
 */
export function computeConcentricRiskLayout(
  nodes: GraphNode[],
  edges: GraphEdge[],
  context?: {
    crownJewelNodeIds?: Set<string>;
    entryPointNodeIds?: Set<string>;
    activePathNodeIds?: Set<string>;
  },
): Record<string, Point> {
  if (nodes.length === 0) return {};
  const deg = new Map<string, number>();
  for (const n of nodes) deg.set(n.id, 0);
  for (const e of edges) {
    deg.set(e.source_node_id, (deg.get(e.source_node_id) ?? 0) + 1);
    deg.set(e.target_node_id, (deg.get(e.target_node_id) ?? 0) + 1);
  }

  const ranked = [...nodes].sort((a, b) => {
    const metaA = deriveNodeRisk(a, deg.get(a.id) ?? 0, context);
    const metaB = deriveNodeRisk(b, deg.get(b.id) ?? 0, context);
    return metaB.riskScore - metaA.riskScore;
  });

  const positions = new Map<string, Point>();
  const ringSizes = [1, 6, 12, 18, 28, 40];
  let cursor = 0;
  let ringIdx = 0;

  while (cursor < ranked.length) {
    const cap = ringSizes[ringIdx] ?? Math.max(16, Math.round(ringIdx * 12));
    const slice = ranked.slice(cursor, cursor + cap);
    const minCircRadius = (slice.length * 160) / (2 * Math.PI);
    const radius = ringIdx === 0 && slice.length === 1 ? 0 : Math.max(ringIdx * 185, minCircRadius);
    slice.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(1, slice.length) - Math.PI / 2;
      positions.set(n.id, {
        x: Math.cos(angle) * radius,
        y: Math.sin(angle) * radius,
      });
    });
    cursor += slice.length;
    ringIdx += 1;
  }

  const resolved = resolveLabelAwareCollisions(
    positions,
    nodes.map((n) => n.id),
    152,
    94,
    36,
  );
  return Object.fromEntries(resolved.entries());
}
