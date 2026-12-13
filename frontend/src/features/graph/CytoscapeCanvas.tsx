import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import { Compass, Eye, EyeOff } from "lucide-react";
import {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from "react";

import type { AttackPathDetail } from "@/lib/api/attackPaths";
import type { GraphEdge, GraphNode } from "@/lib/api/graph";
import { useReducedMotion } from "@/design-system/motion";

import {
  computeConcentricRiskLayout,
  computeLayeredFlowLayout,
  computeSemanticLayout,
  deriveNodeRisk,
  resolveLabelAwareCollisions,
  type GraphExplorerMode,
  type GraphLayoutName,
} from "./graphLayouts";

export type { GraphLayoutName };

export interface CytoscapeCanvasHandle {
  zoomIn: () => void;
  zoomOut: () => void;
  fit: () => void;
  resetViewport: () => void;
  focusNode: (nodeId: string) => void;
  getZoomLevel: () => number;
}

export interface CytoscapeCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  mode: GraphExplorerMode;
  layout: GraphLayoutName;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  focusMode: boolean;
  showMinimap?: boolean;
  expandedHeight?: boolean;
  activeAttackPath?: AttackPathDetail | null;
  entryPointNodeIds?: Set<string>;
  crownJewelNodeIds?: Set<string>;
  highlightedNodeIds?: Set<string>;
  highlightedEdgeIds?: Set<string>;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
  onClearSelection: () => void;
}

interface HoverCardState {
  kind: "node" | "edge";
  x: number;
  y: number;
  title: string;
  subtitle: string;
  badge?: string | null;
  meta?: string;
}

interface MinimapSnapshot {
  bounds: { x1: number; y1: number; w: number; h: number };
  viewport: { x1: number; y1: number; w: number; h: number };
  points: Array<{ id: string; x: number; y: number; color: string; highlighted: boolean }>;
}

function canUseCanvas2d(): boolean {
  if (typeof document === "undefined") return false;
  try {
    const canvas = document.createElement("canvas");
    return Boolean(canvas.getContext && canvas.getContext("2d"));
  } catch {
    return false;
  }
}

export const CytoscapeCanvas = forwardRef<CytoscapeCanvasHandle, CytoscapeCanvasProps>(
  function CytoscapeCanvas(
    {
      nodes,
      edges,
      mode,
      layout,
      selectedNodeId,
      selectedEdgeId,
      focusMode,
      showMinimap = true,
      expandedHeight = false,
      activeAttackPath = null,
      entryPointNodeIds,
      crownJewelNodeIds,
      highlightedNodeIds,
      highlightedEdgeIds,
      onSelectNode,
      onSelectEdge,
      onClearSelection,
    },
    ref,
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const cyRef = useRef<Core | null>(null);
    const [zoomPct, setZoomPct] = useState(100);
    const [hoverCard, setHoverCard] = useState<HoverCardState | null>(null);
    const [legendCompact, setLegendCompact] = useState(false);
    const [minimapVisible, setMinimapVisible] = useState(showMinimap);
    const [minimap, setMinimap] = useState<MinimapSnapshot | null>(null);
    const prefersReducedMotion = useReducedMotion();

    useEffect(() => {
      setMinimapVisible(showMinimap);
    }, [showMinimap]);

    const riskContext = useMemo(
      () => ({
        crownJewelNodeIds,
        entryPointNodeIds,
        activePathNodeIds: highlightedNodeIds,
      }),
      [crownJewelNodeIds, entryPointNodeIds, highlightedNodeIds],
    );

    const degreeMap = useMemo(() => {
      const map = new Map<string, number>();
      for (const n of nodes) map.set(n.id, 0);
      for (const e of edges) {
        map.set(e.source_node_id, (map.get(e.source_node_id) ?? 0) + 1);
        map.set(e.target_node_id, (map.get(e.target_node_id) ?? 0) + 1);
      }
      return map;
    }, [nodes, edges]);

    const nodeMetaMap = useMemo(() => {
      const map = new Map<string, ReturnType<typeof deriveNodeRisk>>();
      for (const n of nodes) {
        map.set(n.id, deriveNodeRisk(n, degreeMap.get(n.id) ?? 0, riskContext));
      }
      return map;
    }, [nodes, degreeMap, riskContext]);

    const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

    const presetPositions = useMemo(() => {
      if (layout === "layered") return computeLayeredFlowLayout(nodes, edges);
      if (layout === "concentric") return computeConcentricRiskLayout(nodes, edges, riskContext);
      if (layout === "semantic") {
        return computeSemanticLayout(nodes, edges, mode, activeAttackPath);
      }
      return {};
    }, [layout, nodes, edges, mode, activeAttackPath, riskContext]);

    const elements = useMemo<ElementDefinition[]>(() => {
      const nodeSet = new Set(nodes.map((n) => n.id));
      const cyNodes: ElementDefinition[] = nodes.map((n) => {
        const meta = nodeMetaMap.get(n.id)!;
        const pos = presetPositions[n.id];
        return {
          group: "nodes",
          position: pos ? { x: pos.x, y: pos.y } : undefined,
          data: {
            id: n.id,
            conciseLabel: meta.conciseLabel,
            fullLabel: meta.fullLabel,
            entityType: n.entity_type,
            color: meta.fillColor,
            shape: meta.shape,
            size: meta.size,
            borderColor: meta.borderColor,
            borderWidth: meta.borderWidth,
            riskTier: meta.riskTier,
            badgeText: meta.badgeText,
            isPathHighlighted: Boolean(highlightedNodeIds?.has(n.id)),
          },
        };
      });

      const cyEdges: ElementDefinition[] = edges
        .filter((e) => nodeSet.has(e.source_node_id) && nodeSet.has(e.target_node_id))
        .map((e) => ({
          group: "edges",
          data: {
            id: e.id,
            source: e.source_node_id,
            target: e.target_node_id,
            label: e.relationship_type,
            classification: e.classification,
            confidence: e.confidence,
            isPathHighlighted: Boolean(highlightedEdgeIds?.has(e.id)),
          },
        }));

      return [...cyNodes, ...cyEdges];
    }, [nodes, edges, nodeMetaMap, presetPositions, highlightedNodeIds, highlightedEdgeIds]);

    const syncMinimapAndZoom = useCallback((cy: Core) => {
      const z = cy.zoom();
      setZoomPct(Math.round(z * 100));
      if (z >= 1.55) {
        cy.edges().addClass("deep-zoom-labels");
        cy.nodes().addClass("deep-zoom-labels");
      } else {
        cy.edges().removeClass("deep-zoom-labels");
        cy.nodes().removeClass("deep-zoom-labels");
      }

      const cyNodes = cy.nodes();
      if (cyNodes.length === 0) {
        setMinimap(null);
        return;
      }
      const bb = cyNodes.boundingBox({});
      const ext = cy.extent();
      const pad = 60;
      const x1 = Math.min(bb.x1, ext.x1) - pad;
      const y1 = Math.min(bb.y1, ext.y1) - pad;
      const x2 = Math.max(bb.x2, ext.x2) + pad;
      const y2 = Math.max(bb.y2, ext.y2) + pad;
      const w = Math.max(100, x2 - x1);
      const h = Math.max(100, y2 - y1);

      const points = cyNodes.map((n) => {
        const p = n.position();
        return {
          id: n.id(),
          x: p.x,
          y: p.y,
          color: String(n.data("color") || "#43c894"),
          highlighted: n.hasClass("selected-entity") || n.hasClass("attack-path-node"),
        };
      });

      setMinimap({
        bounds: { x1, y1, w, h },
        viewport: { x1: ext.x1, y1: ext.y1, w: ext.w, h: ext.h },
        points,
      });
    }, []);

    const applyLayout = useCallback(
      (cy: Core) => {
        if (nodes.length === 0) return;

        if (layout === "cose") {
          const coseLayout = cy.layout({
            name: "cose",
            animate: false,
            padding: 48,
            nodeRepulsion: () => 26000,
            idealEdgeLength: () => 165,
            edgeElasticity: () => 90,
            nodeOverlap: 68,
            componentSpacing: 130,
            nestingFactor: 1.2,
            gravity: 0.18,
            numIter: 900,
          } as unknown as cytoscape.LayoutOptions);
          coseLayout.run();

          // Post-process with label-aware collision resolver so bottom text never overlaps
          const posMap = new Map<string, { x: number; y: number }>();
          const ids: string[] = [];
          cy.nodes().forEach((n) => {
            const p = n.position();
            posMap.set(n.id(), { x: p.x, y: p.y });
            ids.push(n.id());
          });
          const resolved = resolveLabelAwareCollisions(posMap, ids, 152, 94, 40);
          cy.nodes().forEach((n) => {
            const p = resolved.get(n.id());
            if (p) n.position(p);
          });
        } else {
          cy.layout({
            name: "preset",
            animate: false,
            padding: 48,
            fit: true,
          } as cytoscape.LayoutOptions).run();
        }

        cy.fit(undefined, 44);
        syncMinimapAndZoom(cy);
      },
      [layout, nodes.length, syncMinimapAndZoom],
    );

    useImperativeHandle(ref, () => ({
      zoomIn: () => {
        const cy = cyRef.current;
        if (!cy) return;
        cy.zoom({
          level: Math.min(2.8, cy.zoom() * 1.25),
          renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
        });
      },
      zoomOut: () => {
        const cy = cyRef.current;
        if (!cy) return;
        cy.zoom({
          level: Math.max(0.22, cy.zoom() * 0.8),
          renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
        });
      },
      fit: () => {
        cyRef.current?.fit(undefined, 44);
      },
      resetViewport: () => {
        const cy = cyRef.current;
        if (!cy) return;
        applyLayout(cy);
      },
      focusNode: (nodeId: string) => {
        const cy = cyRef.current;
        if (!cy) return;
        const target = cy.getElementById(nodeId);
        if (target && target.length > 0) {
          cy.animate({
            fit: { eles: target.closedNeighborhood(), padding: 80 },
            duration: prefersReducedMotion ? 0 : 280,
          });
        }
      },
      getZoomLevel: () => cyRef.current?.zoom() ?? 1,
    }));

    useEffect(() => {
      const supportsCanvas = canUseCanvas2d();
      if (supportsCanvas && !containerRef.current) return;

      const cy = cytoscape({
        container: supportsCanvas ? containerRef.current : undefined,
        headless: !supportsCanvas,
        elements,
        minZoom: 0.2,
        maxZoom: 2.8,
        wheelSensitivity: 0.22,
        style: [
          {
            selector: "node",
            style: {
              "background-color": "data(color)",
              shape: "data(shape)" as unknown as cytoscape.Css.NodeShape,
              label: "data(conciseLabel)",
              color: "#e8eee9",
              "font-size": "10px",
              "font-weight": 500,
              "font-family": "Inter, system-ui, sans-serif",
              "text-valign": "bottom",
              "text-margin-y": 6,
              "text-max-width": "118px",
              "text-wrap": "ellipsis",
              "text-background-color": "#101815",
              "text-background-opacity": 0.94,
              "text-background-padding": "3px",
              "text-background-shape": "roundrectangle",
              width: "data(size)",
              height: "data(size)",
              "border-width": "data(borderWidth)",
              "border-color": "data(borderColor)",
              "transition-property": "opacity, border-color, border-width, width, height",
              "transition-duration": prefersReducedMotion ? 0 : 180,
            },
          },
          {
            selector: "node.deep-zoom-labels",
            style: {
              label: "data(fullLabel)",
              "text-max-width": "165px",
              "font-size": "11px",
            },
          },
          {
            selector: "node.hovered-entity",
            style: {
              label: "data(fullLabel)",
              "text-max-width": "220px",
              color: "#f0f5f1",
              "border-color": "#c5a96f",
              "border-width": 3.5,
              "z-index": 30,
            },
          },
          {
            selector: "node.attack-path-node",
            style: {
              "border-width": 3.5,
              "border-color": "#c5a96f",
              "overlay-color": "#c5a96f",
              "overlay-opacity": 0.1,
              "z-index": 25,
            },
          },
          {
            selector: "node.neighbor-entity",
            style: {
              label: "data(fullLabel)",
              "text-max-width": "180px",
              color: "#f0f5f1",
              "border-color": "#70b998",
              "border-width": 3,
              opacity: 1,
              "z-index": 20,
            },
          },
          {
            selector: "node.selected-entity",
            style: {
              label: "data(fullLabel)",
              "text-max-width": "220px",
              color: "#f0f5f1",
              "font-weight": 700,
              "border-width": 4,
              "border-color": "#43c894",
              "overlay-color": "#43c894",
              "overlay-opacity": 0.14,
              "z-index": 40,
            },
          },
          {
            selector: "node.dimmed",
            style: {
              opacity: 0.16,
              "text-opacity": 0.12,
            },
          },
          {
            selector: "edge",
            style: {
              width: 1.4,
              "line-color": "#62736a",
              "target-arrow-color": "#62736a",
              "target-arrow-shape": "triangle",
              "arrow-scale": 0.85,
              "curve-style": "bezier",
              "control-point-step-size": 36,
              opacity: 0.65,
              label: "",
              "font-size": "8.5px",
              "font-family": "monospace",
              color: "#9eada3",
              "text-rotation": "autorotate",
              "text-background-color": "#101815",
              "text-background-opacity": 0.94,
              "text-background-padding": "3px",
              "text-background-shape": "roundrectangle",
              "transition-property": "opacity, line-color, width",
              "transition-duration": prefersReducedMotion ? 0 : 180,
            },
          },
          {
            selector: 'edge[classification = "inferred"]',
            style: {
              "line-style": "dashed",
              "line-dash-pattern": [6, 4],
              "line-color": "#d89c61",
              "target-arrow-color": "#d89c61",
              opacity: 0.78,
            },
          },
          {
            selector: "edge.deep-zoom-labels",
            style: {
              label: "data(label)",
              color: "#b7c5bb",
            },
          },
          {
            selector: "edge.attack-path-edge",
            style: {
              width: 3,
              "line-color": "#c5a96f",
              "target-arrow-color": "#c5a96f",
              opacity: 1,
              label: "data(label)",
              color: "#f0e5cb",
              "z-index": 25,
            },
          },
          {
            selector: 'edge.attack-path-edge[classification = "inferred"]',
            style: {
              "line-color": "#d89c61",
              "target-arrow-color": "#d89c61",
              color: "#f0dbbb",
            },
          },
          {
            selector: "edge.neighbor-edge",
            style: {
              width: 2.2,
              "line-color": "#70b998",
              "target-arrow-color": "#70b998",
              opacity: 0.95,
              label: "data(label)",
              color: "#cee1d4",
              "z-index": 20,
            },
          },
          {
            selector: "edge.hovered-edge",
            style: {
              width: 2.8,
              "line-color": "#43c894",
              "target-arrow-color": "#43c894",
              opacity: 1,
              label: "data(label)",
              color: "#F8FAFC",
              "z-index": 35,
            },
          },
          {
            selector: "edge.selected-edge",
            style: {
              width: 3.4,
              "line-color": "#43c894",
              "target-arrow-color": "#43c894",
              opacity: 1,
              label: "data(label)",
              color: "#f0f5f1",
              "z-index": 40,
            },
          },
          {
            selector: "edge.dimmed",
            style: {
              opacity: 0.1,
              label: "",
            },
          },
        ],
      });

      applyLayout(cy);

      cy.on("tap", "node", (evt) => {
        onSelectNode(evt.target.id());
      });
      cy.on("tap", "edge", (evt) => {
        onSelectEdge(evt.target.id());
      });
      cy.on("tap", (evt) => {
        if (evt.target === cy) {
          onClearSelection();
        }
      });

      cy.on("mouseover", "node", (evt) => {
        const n = evt.target;
        n.addClass("hovered-entity");
        const rawNode = nodeMap.get(n.id());
        const meta = nodeMetaMap.get(n.id());
        if (!rawNode || !meta) return;
        const pos = evt.renderedPosition ?? { x: 16, y: 16 };
        const extra = [
          rawNode.entity_type,
          typeof rawNode.attributes_json?.criticality === "string"
            ? `${rawNode.attributes_json.criticality} criticality`
            : null,
          typeof rawNode.attributes_json?.priority_level === "string"
            ? `priority: ${rawNode.attributes_json.priority_level}`
            : null,
        ]
          .filter(Boolean)
          .join(" · ");
        setHoverCard({
          kind: "node",
          x: pos.x,
          y: pos.y,
          title: meta.fullLabel,
          subtitle: extra,
          badge: meta.badgeText,
          meta: `${rawNode.source_table}`,
        });
      });

      cy.on("mouseout", "node", (evt) => {
        evt.target.removeClass("hovered-entity");
        setHoverCard(null);
      });

      cy.on("mouseover", "edge", (evt) => {
        const ed = evt.target;
        ed.addClass("hovered-edge");
        const src = nodeMap.get(String(ed.data("source")))?.display_name ?? String(ed.data("source"));
        const tgt = nodeMap.get(String(ed.data("target")))?.display_name ?? String(ed.data("target"));
        const conf = ed.data("confidence");
        const pos = evt.renderedPosition ?? { x: 16, y: 16 };
        setHoverCard({
          kind: "edge",
          x: pos.x,
          y: pos.y,
          title: `${src} → ${tgt}`,
          subtitle: `${String(ed.data("label"))} · ${String(ed.data("classification"))}`,
          badge: typeof conf === "number" ? `${Math.round(conf * 100)}% confidence` : null,
        });
      });

      cy.on("mouseout", "edge", (evt) => {
        evt.target.removeClass("hovered-edge");
        setHoverCard(null);
      });

      cy.on("zoom pan layoutstop", () => {
        syncMinimapAndZoom(cy);
      });

      cyRef.current = cy;
      return () => {
        cy.destroy();
        cyRef.current = null;
        setHoverCard(null);
      };
    }, [elements, applyLayout, nodeMap, nodeMetaMap, onClearSelection, onSelectEdge, onSelectNode, prefersReducedMotion, syncMinimapAndZoom]);

    // Apply selection, neighbor focus, dimming, and attack-path classes cleanly without rebuilding graph
    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;

      cy.elements().removeClass(
        "selected-entity selected-edge neighbor-entity neighbor-edge dimmed attack-path-node attack-path-edge",
      );

      if (highlightedNodeIds && highlightedNodeIds.size > 0) {
        cy.nodes().forEach((n) => {
          if (highlightedNodeIds.has(n.id())) n.addClass("attack-path-node");
        });
      }
      if (highlightedEdgeIds && highlightedEdgeIds.size > 0) {
        cy.edges().forEach((e) => {
          if (highlightedEdgeIds.has(e.id())) e.addClass("attack-path-edge");
        });
      }

      if (selectedNodeId) {
        const nodeEl = cy.getElementById(selectedNodeId);
        if (nodeEl.length > 0) {
          nodeEl.addClass("selected-entity");
          const connectedEdges = nodeEl.connectedEdges();
          const neighbors = nodeEl.neighborhood().nodes();
          connectedEdges.addClass("neighbor-edge");
          neighbors.addClass("neighbor-entity");

          if (focusMode) {
            const focusedIds = new Set<string>([
              nodeEl.id(),
              ...neighbors.map((n) => n.id()),
            ]);
            const focusedEdgeIds = new Set<string>(connectedEdges.map((e) => e.id()));
            cy.nodes().forEach((n) => {
              if (!focusedIds.has(n.id())) n.addClass("dimmed");
            });
            cy.edges().forEach((e) => {
              if (!focusedEdgeIds.has(e.id())) e.addClass("dimmed");
            });
          }
        }
      } else if (selectedEdgeId) {
        const edgeEl = cy.getElementById(selectedEdgeId);
        if (edgeEl.length > 0) {
          edgeEl.addClass("selected-edge");
          const endpoints = edgeEl.connectedNodes();
          endpoints.addClass("neighbor-entity");

          if (focusMode) {
            const endpointIds = new Set<string>(endpoints.map((n) => n.id()));
            cy.nodes().forEach((n) => {
              if (!endpointIds.has(n.id())) n.addClass("dimmed");
            });
            cy.edges().forEach((e) => {
              if (e.id() !== edgeEl.id()) e.addClass("dimmed");
            });
          }
        }
      } else if (mode === "attack_path" && highlightedNodeIds && highlightedNodeIds.size > 0 && focusMode) {
        cy.nodes().forEach((n) => {
          if (!highlightedNodeIds.has(n.id())) n.addClass("dimmed");
        });
        cy.edges().forEach((e) => {
          if (!highlightedEdgeIds?.has(e.id())) e.addClass("dimmed");
        });
      }

      syncMinimapAndZoom(cy);
    }, [
      selectedNodeId,
      selectedEdgeId,
      focusMode,
      mode,
      highlightedNodeIds,
      highlightedEdgeIds,
      syncMinimapAndZoom,
    ]);

    function handleMinimapClick(evt: React.MouseEvent<SVGSVGElement>) {
      const cy = cyRef.current;
      if (!cy || !minimap) return;
      const rect = evt.currentTarget.getBoundingClientRect();
      const rx = (evt.clientX - rect.left) / rect.width;
      const ry = (evt.clientY - rect.top) / rect.height;
      const targetModelX = minimap.bounds.x1 + rx * minimap.bounds.w;
      const targetModelY = minimap.bounds.y1 + ry * minimap.bounds.h;
      const z = cy.zoom();
      cy.animate({
        pan: {
          x: cy.width() / 2 - targetModelX * z,
          y: cy.height() / 2 - targetModelY * z,
        },
        duration: prefersReducedMotion ? 0 : 200,
      });
    }

    const canvasHeightClass = expandedHeight ? "h-[74vh] min-h-[580px]" : "h-[600px]";

    return (
      <div
        className={`relative w-full overflow-hidden rounded-xl border border-graph-border bg-[#0b1210] shadow-obsidian ${canvasHeightClass}`}
      >
        <div
          aria-hidden="true"
          className="aegis-grid-backdrop pointer-events-none absolute inset-0 opacity-45"
        />

        <div
          ref={containerRef}
          data-testid="cytoscape-graph-container"
          aria-label="Interactive Attack Knowledge Graph Canvas"
          className="relative z-10 h-full w-full"
        />

        {/* Zoom level & progressive-disclosure status indicator */}
        <div className="pointer-events-none absolute left-3 top-3 z-20 flex items-center gap-2 rounded-lg border border-graph-border bg-[#101815]/90 px-2.5 py-1 font-mono text-[10px] text-slate-300 backdrop-blur-sm">
          <span className="text-cyan-400">{zoomPct}%</span>
          <span className="text-slate-600">|</span>
          <span>
            {zoomPct >= 155
              ? "Deep zoom: full labels & relationships visible"
              : "Overview: hover/select for full details"}
          </span>
        </div>

        {/* Floating Obsidian Hover Card */}
        {hoverCard ? (
          <div
            role="status"
            style={{
              left: Math.min(Math.max(hoverCard.x + 14, 12), 420),
              top: Math.max(hoverCard.y - 12, 42),
            }}
            className="pointer-events-none absolute z-30 max-w-xs rounded-xl border border-cyan-500/40 bg-[#101815]/95 px-3 py-2 text-xs shadow-obsidian backdrop-blur-md"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="break-words font-semibold text-white">{hoverCard.title}</span>
              {hoverCard.badge ? (
                <span className="shrink-0 rounded bg-cyan-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-cyan-300">
                  {hoverCard.badge}
                </span>
              ) : null}
            </div>
            <div className="mt-0.5 font-mono text-[10px] text-slate-300">{hoverCard.subtitle}</div>
            {hoverCard.meta ? (
              <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                src: {hoverCard.meta}
              </div>
            ) : null}
          </div>
        ) : null}

        {/* Compact Collapsible Legend */}
        <div className="absolute bottom-3 left-3 z-20 flex flex-col gap-1.5">
          <button
            type="button"
            onClick={() => setLegendCompact((prev) => !prev)}
            className="inline-flex w-fit items-center gap-1.5 rounded-lg border border-graph-border bg-[#101815]/90 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-slate-300 backdrop-blur-sm hover:border-cyan-500/40"
          >
            {legendCompact ? <Eye className="h-3 w-3 text-cyan-400" /> : <EyeOff className="h-3 w-3 text-slate-400" />}
            Legend
          </button>
          {!legendCompact ? (
            <div className="pointer-events-none flex max-w-xl flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg border border-graph-border bg-[#101815]/90 px-3 py-2 text-[11px] text-slate-200 backdrop-blur-sm">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-[#4bc696]" /> Asset / Repo
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm border border-rose-400 bg-[#c5a96f]" /> Sensitive / Crown Jewel
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#d0ddd4]" /> User / Identity
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rotate-45 bg-[#7d9ca0]" /> Network
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-sm bg-[#80b69d]" /> Package
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#d89c61]" /> Vuln / Finding
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-2.5 rounded-full bg-[#df7068]" /> ML Detection
              </span>
              <span className="border-l border-slate-700 pl-2 font-mono text-[10px] text-slate-300">
                <span className="text-cyan-400">━━</span> Observed &nbsp;{" "}
                <span className="text-amber-400">┄┄</span> Inferred
              </span>
            </div>
          ) : null}
        </div>

        {/* Interactive Minimap Navigator */}
        {minimapVisible && minimap ? (
          <div className="absolute bottom-3 right-3 z-20 overflow-hidden rounded-xl border border-graph-border bg-[#101815]/92 p-1.5 shadow-obsidian backdrop-blur-md">
            <div className="mb-1 flex items-center justify-between px-1 text-[9px] font-semibold uppercase tracking-wider text-slate-400">
              <span className="inline-flex items-center gap-1">
                <Compass className="h-2.5 w-2.5 text-cyan-400" /> Map
              </span>
              <button
                type="button"
                onClick={() => setMinimapVisible(false)}
                className="text-slate-500 hover:text-slate-200"
                aria-label="Hide minimap"
              >
                ×
              </button>
            </div>
            <svg
              width={132}
              height={84}
              viewBox={`${minimap.bounds.x1} ${minimap.bounds.y1} ${minimap.bounds.w} ${minimap.bounds.h}`}
              onClick={handleMinimapClick}
              className="cursor-crosshair rounded border border-slate-800 bg-[#0b1210]"
              aria-label="Graph overview minimap"
            >
              {minimap.points.map((pt) => (
                <circle
                  key={pt.id}
                  cx={pt.x}
                  cy={pt.y}
                  r={Math.max(minimap.bounds.w * 0.018, pt.highlighted ? 16 : 10)}
                  fill={pt.highlighted ? "#c5a96f" : pt.color}
                  opacity={pt.highlighted ? 1 : 0.78}
                />
              ))}
              <rect
                x={minimap.viewport.x1}
                y={minimap.viewport.y1}
                width={minimap.viewport.w}
                height={minimap.viewport.h}
                fill="rgba(67, 200, 148, 0.08)"
                stroke="#43c894"
                strokeWidth={Math.max(minimap.bounds.w * 0.012, 8)}
              />
            </svg>
          </div>
        ) : null}
      </div>
    );
  },
);
