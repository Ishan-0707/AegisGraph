import {
  Activity,
  Bot,
  Boxes,
  FileSearch,
  GitBranch,
  LayoutDashboard,
  Network,
  Radar,
  ShieldAlert,
  SlidersHorizontal,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  id: string;
  label: string;
  path: string;
  icon: LucideIcon;
  group: "Foundation" | "Intelligence" | "Operations";
  phase: number;
  implemented: boolean;
  summary: string;
}

export const PLATFORM_NAV_ITEMS: NavItem[] = [
  {
    id: "dashboard",
    label: "Foundation Preview",
    path: "/",
    icon: LayoutDashboard,
    group: "Foundation",
    phase: 1,
    implemented: true,
    summary: "Live backend, PostgreSQL, pgvector, and Redis connectivity overview.",
  },
  {
    id: "system-health",
    label: "System & Runtime",
    path: "/system/health",
    icon: Activity,
    group: "Foundation",
    phase: 1,
    implemented: true,
    summary: "Live dependency probes, runtime versions, and module readiness.",
  },
  {
    id: "assets",
    label: "Assets & Crown Jewels",
    path: "/assets",
    icon: Boxes,
    group: "Foundation",
    phase: 2,
    implemented: false,
    summary: "Workspace asset inventory, exposure flags, and criticality classification.",
  },
  {
    id: "scans",
    label: "Security Scans",
    path: "/scans",
    icon: Radar,
    group: "Intelligence",
    phase: 3,
    implemented: false,
    summary: "Semgrep, OSV-Scanner, and Trivy ingestion pipelines.",
  },
  {
    id: "vulnerabilities",
    label: "Vulnerability Intel",
    path: "/vulnerabilities",
    icon: ShieldAlert,
    group: "Intelligence",
    phase: 4,
    implemented: false,
    summary: "Deduplicated findings enriched with NVD, CISA KEV, FIRST EPSS, and ATT&CK.",
  },
  {
    id: "graph",
    label: "Topology Graph",
    path: "/graph",
    icon: Network,
    group: "Intelligence",
    phase: 5,
    implemented: false,
    summary: "Interactive Cytoscape.js asset, package, and vulnerability graph.",
  },
  {
    id: "attack-paths",
    label: "Attack Paths",
    path: "/attack-paths",
    icon: GitBranch,
    group: "Intelligence",
    phase: 6,
    implemented: false,
    summary: "Explainable multi-hop exploit chains and remediation chokepoints.",
  },
  {
    id: "ml-analytics",
    label: "ML Threat Analytics",
    path: "/ml-analytics",
    icon: Activity,
    group: "Operations",
    phase: 7,
    implemented: false,
    summary: "Scikit-learn and PyTorch behavioral anomaly detection and model metrics.",
  },
  {
    id: "analyst",
    label: "AI Security Analyst",
    path: "/analyst",
    icon: Bot,
    group: "Operations",
    phase: 8,
    implemented: false,
    summary: "Evidence-grounded RAG analyst copilot backed by pgvector and OpenRouter.",
  },
  {
    id: "simulations",
    label: "What-If Simulator",
    path: "/simulations",
    icon: SlidersHorizontal,
    group: "Operations",
    phase: 9,
    implemented: false,
    summary: "Non-destructive remediation simulation on the workspace attack graph.",
  },
  {
    id: "investigations",
    label: "Investigations",
    path: "/investigations",
    icon: FileSearch,
    group: "Operations",
    phase: 9,
    implemented: false,
    summary: "Security case management and executive/technical report exports.",
  },
];
