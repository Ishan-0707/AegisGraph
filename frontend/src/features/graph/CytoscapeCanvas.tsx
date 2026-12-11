import cytoscape, { type Core, type ElementDefinition } from "cytoscape";
import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef } from "react";

import type { GraphEdge, GraphNode, GraphNodeType } from "@/lib/api/graph";

export type GraphLayoutName = "cose" | "breadthfirst" | "concentric" | "circle";

export interface CytoscapeCanvasHandle {
  zoomIn: () => void;
  zoomOut: () => void;
  fit: () => void;
  resetViewport: () => void;
  focusNode: (nodeId: string) => void;
}

export interface CytoscapeCanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  layout: GraphLayoutName;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
  onClearSelection: () => void;
}

export const ENTITY_COLOR_MAP: Record<GraphNodeType, string> = {
  asset: "#14B8A6",
  repository: "#14B8A6",
  sensitive_resource: "#0D9488",
  user: "#F8FAFC",
  identity: "#E2E8F0",
  network_address: "#A855F7",
  software_package: "#06B6D4",
  vulnerability: "#F59E0B",
  finding: "#D97706",
  detection: "#F59E0B",
  workspace: "#3B82F6",
};

const ENTITY_SHAPE_MAP: Record<GraphNodeType, string> = {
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
      layout,
      selectedNodeId,
      selectedEdgeId,
      onSelectNode,
      onSelectEdge,
      onClearSelection,
    },
    ref,
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const cyRef = useRef<Core | null>(null);

    const elements = useMemo<ElementDefinition[]>(() => {
      const nodeSet = new Set(nodes.map((n) => n.id));
      const cyNodes: ElementDefinition[] = nodes.map((n) => ({
        group: "nodes",
        data: {
          id: n.id,
          label: n.display_name,
          entityType: n.entity_type,
          color: ENTITY_COLOR_MAP[n.entity_type] || "#14B8A6",
          shape: ENTITY_SHAPE_MAP[n.entity_type] || "ellipse",
          textColor: n.entity_type === "user" || n.entity_type === "identity" ? "#0F172A" : "#F8FAFC",
        },
      }));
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
          },
        }));
      return [...cyNodes, ...cyEdges];
    }, [nodes, edges]);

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
      fit: () => {
        cyRef.current?.fit(undefined, 32);
      },
      resetViewport: () => {
        const cy = cyRef.current;
        if (!cy) return;
        cy.layout({ name: layout, animate: false, padding: 28 } as cytoscape.LayoutOptions).run();
        cy.fit(undefined, 32);
      },
      focusNode: (nodeId: string) => {
        const cy = cyRef.current;
        if (!cy) return;
        const target = cy.getElementById(nodeId);
        if (target && target.length > 0) {
          cy.animate({ fit: { eles: target.closedNeighborhood(), padding: 48 }, duration: 250 });
        }
      },
    }));

    useEffect(() => {
      const supportsCanvas = canUseCanvas2d();
      if (supportsCanvas && !containerRef.current) return;

      const cy = cytoscape({
        container: supportsCanvas ? containerRef.current : undefined,
        headless: !supportsCanvas,
        elements,
        minZoom: 0.2,
        maxZoom: 3.0,
        wheelSensitivity: 0.25,
        style: [
          {
            selector: "node",
            style: {
              "background-color": "data(color)",
              shape: "data(shape)" as unknown as cytoscape.Css.NodeShape,
              label: "data(label)",
              color: "#E2E8F0",
              "font-size": "10px",
              "font-family": "Inter, ui-sans-serif, system-ui, sans-serif",
              "text-valign": "bottom",
              "text-margin-y": 5,
              "text-max-width": "110px",
              "text-wrap": "ellipsis",
              width: 30,
              height: 30,
              "border-width": 1.5,
              "border-color": "#0F172A",
            },
          },
          {
            selector: "node.selected-entity",
            style: {
              "border-width": 3.5,
              "border-color": "#3B82F6",
              width: 38,
              height: 38,
            },
          },
          {
            selector: "edge",
            style: {
              width: 1.5,
              "line-color": "#64748B",
              "target-arrow-color": "#64748B",
              "target-arrow-shape": "triangle",
              "curve-style": "bezier",
              label: "data(label)",
              "font-size": "8px",
              color: "#94A3B8",
              "text-rotation": "autorotate",
              "text-background-color": "#0B111E",
              "text-background-opacity": 0.85,
              "text-background-padding": "2px",
            },
          },
          {
            selector: 'edge[classification = "inferred"]',
            style: {
              "line-style": "dashed",
              "line-dash-pattern": [6, 4],
              "line-color": "#94A3B8",
              "target-arrow-color": "#94A3B8",
            },
          },
          {
            selector: "edge.selected-edge",
            style: {
              width: 3,
              "line-color": "#3B82F6",
              "target-arrow-color": "#3B82F6",
              color: "#FFFFFF",
            },
          },
        ],
        layout: {
          name: layout,
          animate: false,
          padding: 28,
        } as cytoscape.LayoutOptions,
      });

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

      cyRef.current = cy;
      return () => {
        cy.destroy();
        cyRef.current = null;
      };
    }, [elements, layout, onClearSelection, onSelectEdge, onSelectNode]);

    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;
      cy.elements().removeClass("selected-entity selected-edge");
      if (selectedNodeId) {
        cy.getElementById(selectedNodeId).addClass("selected-entity");
      }
      if (selectedEdgeId) {
        cy.getElementById(selectedEdgeId).addClass("selected-edge");
      }
    }, [selectedNodeId, selectedEdgeId]);

    return (
      <div className="relative h-[540px] w-full overflow-hidden rounded-lg border border-graph-border bg-graph-canvas">
        <div
          ref={containerRef}
          data-testid="cytoscape-graph-container"
          aria-label="Interactive Attack Knowledge Graph Canvas"
          className="h-full w-full"
        />
        <div className="pointer-events-none absolute bottom-3 left-3 flex flex-wrap items-center gap-3 rounded-md border border-graph-border bg-graph-surface/90 px-3 py-1.5 text-[11px] text-slate-200 backdrop-blur-xs">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#14B8A6]" /> Asset / Repo
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border border-slate-400 bg-[#F8FAFC]" /> User / Identity
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rotate-45 bg-[#A855F7]" /> Network
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-[#06B6D4]" /> Package
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-[#F59E0B]" /> Vuln / Finding
          </span>
          <span className="border-l border-slate-700 pl-2 font-mono text-[10px] text-slate-300">
            ― Observed &nbsp; ┄ Inferred
          </span>
        </div>
      </div>
    );
  },
);
