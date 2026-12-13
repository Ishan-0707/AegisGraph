import cytoscape from "cytoscape";
import {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
} from "react";

import type { AttackPathStep } from "@/lib/api/attackPaths";
import type { GraphEdge, GraphNode } from "@/lib/api/graph";
import { useReducedMotion } from "@/design-system/motion";

const ENTITY_COLORS: Record<string, string> = {
  asset: "#4bc696",
  repository: "#69c69d",
  sensitive_resource: "#c5a96f",
  software_package: "#80b69d",
  vulnerability: "#d89c61",
  finding: "#c5a96f",
  detection: "#df7068",
  network_address: "#7d9ca0",
  user: "#d0ddd4",
  identity: "#b9c9bf",
  workspace: "#70b998",
};

const RISK_HIGHLIGHT_COLORS: Record<string, string> = {
  critical: "#e16f67",
  high: "#d89c61",
  medium: "#d3b36e",
  low: "#70b998",
};

export interface AttackPathCanvasHandle {
  zoomIn: () => void;
  zoomOut: () => void;
  fit: () => void;
  resetViewport: () => void;
}

export interface AttackPathCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  entryNodeIds: Set<string>;
  crownJewelNodeIds: Set<string>;
  highlightedSteps: AttackPathStep[];
  highlightedRiskLevel?: string;
  selectedNodeId: string | null;
  selectedStepId: string | null;
  onSelectNode: (nodeId: string | null) => void;
  onSelectStep: (step: AttackPathStep | null) => void;
}

function canUseCanvas2d(): boolean {
  try {
    const canvas = document.createElement("canvas");
    return Boolean(canvas.getContext && canvas.getContext("2d"));
  } catch {
    return false;
  }
}

export const AttackPathCanvas = forwardRef<AttackPathCanvasHandle, AttackPathCanvasProps>(
  function AttackPathCanvas(
    {
      nodes,
      edges,
      entryNodeIds,
      crownJewelNodeIds,
      highlightedSteps,
      highlightedRiskLevel = "high",
      selectedNodeId,
      selectedStepId,
      onSelectNode,
      onSelectStep,
    },
    ref,
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const cyRef = useRef<cytoscape.Core | null>(null);
    const prefersReducedMotion = useReducedMotion();

    const activeChainIds = useMemo(() => {
      const nodeIds = new Set<string>();
      const edgeIds = new Set<string>();
      const stepEdgePairs = new Set<string>();
      for (const s of highlightedSteps) {
        nodeIds.add(s.source_node_id);
        nodeIds.add(s.target_node_id);
        if (s.graph_edge_id) edgeIds.add(s.graph_edge_id);
        stepEdgePairs.add(`${s.source_node_id}->${s.target_node_id}`);
      }
      return { nodeIds, edgeIds, stepEdgePairs };
    }, [highlightedSteps]);

    const elements = useMemo(() => {
      const hasHighlight = highlightedSteps.length > 0;
      const highlightColor = RISK_HIGHLIGHT_COLORS[highlightedRiskLevel] ?? "#70b998";

      const nodeMap = new Map(nodes.map((n) => [n.id, n]));
      // Ensure every node referenced in highlightedSteps appears even if visualization capped
      for (const step of highlightedSteps) {
        if (!nodeMap.has(step.source_node_id)) {
          nodeMap.set(step.source_node_id, {
            id: step.source_node_id,
            workspace_id: "",
            node_key: step.source_node_id,
            entity_type: step.source_entity_type as GraphNode["entity_type"],
            display_name: step.source_display_name,
            source_table: "graph_nodes",
            source_id: step.source_node_id,
            attributes_json: {},
            provenance_json: {},
            is_active: true,
            created_at: "",
            updated_at: "",
          });
        }
        if (!nodeMap.has(step.target_node_id)) {
          nodeMap.set(step.target_node_id, {
            id: step.target_node_id,
            workspace_id: "",
            node_key: step.target_node_id,
            entity_type: step.target_entity_type as GraphNode["entity_type"],
            display_name: step.target_display_name,
            source_table: "graph_nodes",
            source_id: step.target_node_id,
            attributes_json: {},
            provenance_json: {},
            is_active: true,
            created_at: "",
            updated_at: "",
          });
        }
      }

      const cyNodes: cytoscape.ElementDefinition[] = [];
      for (const n of nodeMap.values()) {
        if (n.entity_type === "workspace") continue;
        const isEntry = entryNodeIds.has(n.id);
        const isJewel = crownJewelNodeIds.has(n.id);
        const inChain = !hasHighlight || activeChainIds.nodeIds.has(n.id);
        cyNodes.push({
          data: {
            id: n.id,
            label: isEntry ? `ENTRY · ${n.display_name}` : isJewel ? `JEWEL · ${n.display_name}` : n.display_name,
            entityType: n.entity_type,
            color: ENTITY_COLORS[n.entity_type] ?? "#94A3B8",
            roleKind: isJewel ? "crown_jewel" : isEntry ? "entry_point" : "standard",
            dimmed: inChain ? "no" : "yes",
            highlightColor,
          },
        });
      }

      const cyEdges: cytoscape.ElementDefinition[] = [];
      const seenStepPairs = new Set<string>();
      for (const step of highlightedSteps) {
        const eid = `step-${step.id}`;
        seenStepPairs.add(`${step.source_node_id}->${step.target_node_id}`);
        cyEdges.push({
          data: {
            id: eid,
            source: step.source_node_id,
            target: step.target_node_id,
            label: `#${step.step_order} ${step.relationship_type}`,
            classification: step.observed_status,
            highlighted: "yes",
            highlightColor,
            stepId: step.id,
          },
        });
      }

      for (const e of edges) {
        if (!nodeMap.has(e.source_node_id) || !nodeMap.has(e.target_node_id)) continue;
        const sNode = nodeMap.get(e.source_node_id);
        const tNode = nodeMap.get(e.target_node_id);
        if (sNode?.entity_type === "workspace" || tNode?.entity_type === "workspace") continue;
        const pairKey = `${e.source_node_id}->${e.target_node_id}`;
        if (seenStepPairs.has(pairKey)) continue;
        cyEdges.push({
          data: {
            id: e.id,
            source: e.source_node_id,
            target: e.target_node_id,
            label: e.relationship_type,
            classification: e.classification,
            highlighted: "no",
            highlightColor,
            dimmed: hasHighlight ? "yes" : "no",
          },
        });
      }

      return [...cyNodes, ...cyEdges];
    }, [activeChainIds, crownJewelNodeIds, edges, entryNodeIds, highlightedRiskLevel, highlightedSteps, nodes]);

    useImperativeHandle(ref, () => ({
      zoomIn: () => {
        const cy = cyRef.current;
        if (!cy) return;
        cy.zoom({
          level: cy.zoom() * 1.25,
          renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
        });
      },
      zoomOut: () => {
        const cy = cyRef.current;
        if (!cy) return;
        cy.zoom({
          level: cy.zoom() * 0.8,
          renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
        });
      },
      fit: () => cyRef.current?.fit(undefined, 36),
      resetViewport: () => {
        const cy = cyRef.current;
        if (!cy) return;
        cy.layout({ name: "breadthfirst", directed: true, animate: false, padding: 32 } as cytoscape.LayoutOptions).run();
        cy.fit(undefined, 36);
      },
    }));

    useEffect(() => {
      if (!containerRef.current || !canUseCanvas2d()) return;

      const cy = cytoscape({
        container: containerRef.current,
        elements,
        layout: {
          name: highlightedSteps.length > 0 ? "breadthfirst" : "cose",
          directed: true,
          animate: false,
          padding: 36,
        } as cytoscape.LayoutOptions,
        minZoom: 0.2,
        maxZoom: 3.0,
        wheelSensitivity: 0.25,
        style: [
          {
            selector: "node",
            style: {
              "background-color": "data(color)",
              label: "data(label)",
              color: "#e8eee9",
              "font-size": "10px",
              "font-family": "Inter, system-ui, sans-serif",
              "text-valign": "bottom",
              "text-margin-y": 6,
              "text-background-color": "#101815",
              "text-background-opacity": 0.94,
              "text-background-padding": "3px",
              width: 28,
              height: 28,
              "border-width": 2,
              "border-color": "#62736a",
              "transition-property": "opacity, border-color, border-width, width, height",
              "transition-duration": prefersReducedMotion ? 0 : 180,
            },
          },
          {
            selector: "node[roleKind = 'entry_point']",
            style: {
              shape: "round-rectangle",
              width: 34,
              height: 34,
              "border-width": 3,
              "border-color": "#70b998",
            },
          },
          {
            selector: "node[roleKind = 'crown_jewel']",
            style: {
              shape: "diamond",
              width: 38,
              height: 38,
              "border-width": 3,
              "border-color": "#c5a96f",
            },
          },
          {
            selector: "node[dimmed = 'yes']",
            style: {
              opacity: 0.24,
            },
          },
          {
            selector: "node:selected",
            style: {
              "border-width": 4,
              "border-color": "#43c894",
            },
          },
          {
            selector: "edge",
            style: {
              width: 1.75,
              "line-color": "#62736a",
              "target-arrow-color": "#62736a",
              "target-arrow-shape": "triangle",
              "curve-style": "bezier",
              label: "data(label)",
              "font-size": "8px",
              color: "#9eada3",
              "text-rotation": "autorotate",
              "text-background-color": "#101815",
              "text-background-opacity": 0.94,
              "transition-property": "opacity, line-color, width",
              "transition-duration": prefersReducedMotion ? 0 : 180,
            },
          },
          {
            selector: "edge[classification = 'inferred']",
            style: {
              "line-style": "dashed",
              "line-dash-pattern": [6, 3],
            },
          },
          {
            selector: "edge[dimmed = 'yes']",
            style: {
              opacity: 0.16,
            },
          },
          {
            selector: "edge[highlighted = 'yes']",
            style: {
              width: 3.4,
              "line-color": "data(highlightColor)",
              "target-arrow-color": "data(highlightColor)",
              color: "#F8FAFC",
              opacity: 1,
            },
          },
        ],
      });

      cy.on("tap", "node", (evt) => {
        onSelectNode(String(evt.target.id()));
      });
      cy.on("tap", "edge", (evt) => {
        const sid = evt.target.data("stepId") as string | undefined;
        if (sid) {
          const matched = highlightedSteps.find((s) => s.id === sid) ?? null;
          onSelectStep(matched);
        }
      });
      cy.on("tap", (evt) => {
        if (evt.target === cy) {
          onSelectNode(null);
          onSelectStep(null);
        }
      });

      cyRef.current = cy;
      return () => {
        cy.destroy();
        cyRef.current = null;
      };
    }, [elements, highlightedSteps, onSelectNode, onSelectStep, prefersReducedMotion]);

    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;
      cy.elements().unselect();
      if (selectedNodeId) {
        const ele = cy.getElementById(selectedNodeId);
        if (ele.length > 0) ele.select();
      }
    }, [selectedNodeId]);

    const visibleNodes = nodes.filter((n) => n.entity_type !== "workspace");

    return (
      <div
        className="relative h-[500px] w-full overflow-hidden rounded-xl border border-graph-border bg-graph-canvas"
        data-testid="attack-path-canvas"
      >
        <div ref={containerRef} className="h-full w-full" aria-label="Interactive Attack Path Graph" />

        {/* Accessible path sequence & interactive DOM fallback for headless / keyboard inspection */}
        <div className="pointer-events-auto absolute bottom-3 left-3 right-3 flex max-h-28 flex-wrap items-center gap-1.5 overflow-y-auto rounded-lg border border-graph-border bg-graph-surface/92 p-2.5 text-[11px] backdrop-blur-xs">
          {highlightedSteps.length > 0 ? (
            highlightedSteps.map((step) => {
              const isSelected = selectedStepId === step.id;
              return (
                <button
                  key={step.id}
                  type="button"
                  onClick={() => onSelectStep(step)}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-left font-mono text-[10px] transition-colors ${
                    isSelected
                      ? "border-chrome-accent bg-chrome-accent/25 text-white"
                      : "border-graph-border bg-graph-canvas/85 text-slate-200 hover:border-chrome-accent/60"
                  }`}
                >
                  <span className="text-chrome-accent">#{step.step_order}</span>
                  <span className="truncate max-w-[120px]">{step.source_display_name}</span>
                  <span className="text-slate-400">
                    {step.observed_status === "inferred" ? "--[" : "──["}
                    {step.relationship_type}
                    {step.observed_status === "inferred" ? "]-->" : "]→"}
                  </span>
                  <span className="truncate max-w-[120px]">{step.target_display_name}</span>
                </button>
              );
            })
          ) : (
            visibleNodes.slice(0, 8).map((node) => (
              <button
                key={node.id}
                type="button"
                onClick={() => onSelectNode(node.id)}
                className={`rounded-md border px-2 py-1 font-mono text-[10px] transition-colors ${
                  selectedNodeId === node.id
                    ? "border-chrome-accent bg-chrome-accent/25 text-white"
                    : "border-graph-border bg-graph-canvas/80 text-slate-300 hover:border-chrome-accent/60"
                }`}
              >
                {entryNodeIds.has(node.id)
                  ? `ENTRY: ${node.display_name}`
                  : crownJewelNodeIds.has(node.id)
                    ? `JEWEL: ${node.display_name}`
                    : node.display_name}
              </button>
            ))
          )}
        </div>
      </div>
    );
  },
);
