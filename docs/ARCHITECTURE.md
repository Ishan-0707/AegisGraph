# AegisGraph Architecture

## Architectural Style: Modular Monolith

AegisGraph uses a **modular monolith** architecture so domain logic remains strictly separated and independently testable without premature microservice overhead.

```text
+----------------------------------------------------------------------+
|                Frontend SPA (React + Vite + TypeScript)              |
|   Dark-Mode Enterprise Design System · Auth/RBAC · Assets · Audit    |
+----------------------------------+-----------------------------------+
                                   | REST JSON + HttpOnly Refresh Cookie
                                   v
+----------------------------------------------------------------------+
|                    FastAPI Modular Monolith (Python 3.12)            |
|  core/ (config, database, redis_client, logging, exceptions)         |
|  modules/system/      (live health & runtime readiness)              |
|  modules/auth/        (Argon2id, JWT, refresh rotation, RBAC guards) |
|  modules/workspaces/  (tenant lifecycle & role memberships)          |
|  modules/assets/      (workspace-scoped manual asset inventory)      |
|  modules/audit/       (sanitized security & admin event trail)       |
+--------------------+----------------------------------+--------------+
                     |                                  |
                     v                                  v
+-----------------------------------+    +-----------------------------+
|     PostgreSQL 16 + pgvector      |    |           Redis 7           |
|   SQLAlchemy 2.x + Alembic        |    |  Connectivity & Future Jobs |
+-----------------------------------+    +-----------------------------+
```

## Backend Design Principles

1. **Application Factory (`app.main.create_app`)**: Accepts optional `Settings` overrides for isolated testing.
2. **Environment Configuration (`app.core.config.Settings`)**: Pydantic v2 `BaseSettings` validating database/Redis URL schemes and API prefixes at startup.
3. **Structured JSON Logging (`app.core.logging`)**: Outputs single-line JSON logs tagged with per-request `X-Request-ID` correlation IDs.
4. **Centralized Exception Envelope (`app.core.exceptions`)**: Normalizes `AppError`, HTTP errors, validation errors (`422`), and unhandled exceptions into:
   ```json
   {
     "error": {
       "code": "...",
       "message": "...",
       "details": null,
       "request_id": "..."
     }
   }
   ```
5. **Truthful Health Probes**: `GET /health` and `GET /api/v1/health` execute real SQL (`SELECT 1` + `pg_extension` check for `vector`) and Redis (`PING`) checks, returning HTTP `200` when healthy and HTTP `503` with per-service diagnostics when degraded or unhealthy.
6. **Token Storage & Cookie Security Trade-Offs (Phase 2):**
   - **Access Tokens** (`15m` HS256 JWT) are stored strictly in React memory (`Authorization: Bearer`), avoiding `localStorage` XSS exfiltration risks.
   - **Refresh Tokens** (`7d` HS256 JWT, SHA-256 hashed in `refresh_tokens`) are stored in an `HttpOnly`, `SameSite=Lax`, path-scoped (`/api/v1/auth`) cookie with rotation and reuse detection. In local HTTP development (`COOKIE_SECURE=false`), cookies operate over localhost HTTP; production deployments must enforce HTTPS with `COOKIE_SECURE=true`.
   - **RBAC & Non-Enumeration:** Missing or unauthorized workspaces return `404` (rather than `403`) to prevent cross-tenant workspace ID enumeration, while insufficient permissions inside an authorized workspace return `403` and record an `authz.permission_denied` audit log.
7. **Asynchronous Security Ingestion & Scanner Execution (Phase 3):**
   - **Shared Ingestion Storage:** Validated uploads (files, ZIP/TAR archives, CycloneDX/SPDX SBOMs, pre-generated reports) are hashed (`SHA-256`) and written under workspace-scoped directories on `aegisgraph_ingestion_data`.
   - **Celery Worker Separation (`Dockerfile.worker`):** Scanner binaries (`semgrep` `1.189.0`, `osv-scanner` `2.7.1`, `trivy` `0.77.0`) run in the dedicated `worker` container with `shell=False`, POSIX process-group timeouts, archive bomb/symlink/traversal guards, SSRF IP/host guards on HTTPS repositories, and secret redaction on excerpts.
   - **Normalization Without Fabrication:** Scanner outputs and SBOM components normalize into `security_findings` and `asset_packages` preserving exact scanner provenance (`scanner_version`, `raw_source_ref`, `fingerprint`).
8. **Vulnerability Intelligence, Deduplication & Prioritization (Phase 4):**
   - **Canonical Fingerprinting (`app.modules.vuln_intel.dedup`):** Scoped deterministically to `(workspace_id, fingerprint)` enforced by unique constraint `uq_vuln_findings_ws_fingerprint`. Package findings hash `pkg|asset|package|version|file|cve_or_rule` so OSV-Scanner and Trivy detecting the same CVE on the same artifact merge into one canonical record with all `vulnerability_observations` preserved; code/SAST findings hash `code|asset|scanner|rule|file|line` to avoid collapsing distinct lines or files. Findings sharing a CVE on distinct assets, packages, versions, or files never merge. **Trade-off:** Updating a package version produces a new canonical fingerprint while retaining historical records until resolved/triaged.
   - **Resilient Threat Intelligence Adapters (`app.modules.vuln_intel.clients`):** Independent async `httpx` clients for **NVD API 2.0**, **CISA KEV**, **FIRST EPSS**, and **MITRE ATT&CK STIX** (plus curated CWE crosswalk baseline). Uses `INTEL_CACHE_TTL_SECONDS` PostgreSQL catalog caching, `NVD_RATE_LIMIT_DELAY_SECONDS` pacing, `Retry-After` handling, secret masking (`NVD_API_KEY`), and graceful partial-outage isolation so unavailable providers never break scan findings or erase prior intelligence.
   - **Explainable Prioritization (`app.modules.vuln_intel.prioritizer`, Formula v1.0):** Deterministic `0–100` score keeping raw CVSS/EPSS/KEV fields separate: Base CVSS / scanner fallback (`0–35`), FIRST EPSS probability (`0–25`), CISA KEV wild-exploitation signal (`0` or `20`), Asset criticality & environment (`0–15`), and Observation confidence & remediation (`0–5`). Thresholds: `>=75` Critical, `>=50` High, `>=25` Medium, `>0` Low, info-only with zero intel -> Unrated. Missing signals are surfaced explicitly in `priority_explanation`.
9. **Graph Infrastructure & Relationship Intelligence (Phase 5):**
   - **PostgreSQL Knowledge Graph (`app.modules.graph`):** Persistent workspace-scoped entities (`graph_nodes`) and provenance-preserving edges (`graph_edges`), backed by sync execution logs (`graph_sync_runs`). Supported node types cover `asset`, `repository`, `software_package`, `vulnerability`, `finding`, `detection`, `user`, `identity`, `network_address`, `sensitive_resource`, and `workspace`.
   - **Factual Sync Without Speculation (`app.modules.graph.sync`):** Idempotent synchronization upserts nodes and edges using PostgreSQL `ON CONFLICT DO UPDATE` from Phase 2–4 records (`workspaces`, `assets`, `asset_packages`, `vulnerability_findings`, `vulnerability_observations`, `security_findings`, `security_artifacts`, `workspace_memberships`, `users`) and marks deactivated source entities `is_active=False`. Every edge is explicitly classified as `observed` (direct artifact/scanner/membership evidence) or `inferred` (derived correlation such as shared IP `CONNECTS_TO` or declared owner `ASSOCIATED_WITH` / `HAS_PERMISSION`), never fabricating unsupported network hops or credentials.
   - **Bounded NetworkX Analytics (`app.modules.graph.analytics`):** Builds tenant-isolated `networkx.DiGraph` instances from PostgreSQL records to calculate degree centrality, sampled betweenness centrality (`k<=100`, `seed=42`), weakly connected components, bounded k-hop neighborhoods (`max_hops<=5`, `max_nodes<=250`), and downstream/reverse impact blast-radius summaries. Every analytics response explains calculation scope and limitations.
10. **Attack Path Analysis & Risk Engine (Phase 6A):**
    - **Entry-Point & Crown-Jewel Modeling (`app.modules.attack_paths.pathfinder`):** Entry points detect explicit exposure tags (`internet-facing`, `public`, `dmz`, `ingress`), CISA KEV findings, high/critical vulnerabilities, and exposed applications — strictly never from an `ip_address` alone. Crown jewels require explicit authorized user designation or explicit sensitivity tags (`crown-jewel`, `pii`, `pci`, `critical-db`), strictly never marking all `production` assets automatically.
    - **Bounded Path Discovery & Transition Controls (`app.modules.attack_paths.pathfinder`):** Excludes workspace root nodes as lateral pivot shortcuts, weights directed transitions by observed vs inferred status, confidence, KEV/EPSS/CVSS signals, and uses bounded `nx.shortest_simple_paths` (`max_hops<=6`, `max_paths_per_pair<=10`) with SHA-256 signature deduplication. Controlled reverse pivots through shared infrastructure/identities are explicitly flagged `inferred` with segmentation/ACL limitations.
    - **Explainable Scoring Methodology (`ap-risk-v1.0` in `scoring.py`):** Deterministic `0–100` score keeping raw CVSS/EPSS separate: Vulnerability Exploitation (`0–35`), Crown Jewel Impact (`0–25`), Entry Exposure (`0–15`), Relationship Confidence & Evidence Coverage (`0–15`), and Path Conciseness (`0–10`). Thresholds: `>=75` Critical, `>=55` High, `>=30` Medium, `<30` Low. Missing evidence and inferred transitions surface explicitly alongside `evidence_supported`, `inferred_assisted`, and `incomplete_evidence` path classifications.
    - **Chokepoints & Defensive Remediations (`chokepoints.py`):** Identifies intermediate bottlenecks intersecting multiple routes (`chokepoint_score` `0–100`) and emits non-destructive recommendations strictly separated into `evidence_supported` vs `best_practice`.
11. **ML/DL Threat Detection & Behavioral Analytics (Phase 7):**
    - **Chronological Feature Store (`app.modules.ml_detection.features`, `ml-feat-v1.0`):** Extracts 14 deterministic backward-only rolling features (`failed_auth_ratio_24h`, `actor_auth_freq_24h`, `asset_event_burst_1h`, UTC off-hours activity, unique actor IPs/targets, outcomes, criticality, open vulns, KEV, priority) with explicit missingness tracking and strict chronological sorting (`train`/`val`/`test` 60/20/20 without future leakage).
    - **Dual-Framework CPU ML/DL Pipeline (`sklearn_models.py`, `pytorch_models.py`):** Combines unsupervised anomaly detectors (`IsolationForest` and CPU-only PyTorch `14-10-5-10-14` `TabularAutoencoder`) with Platt-calibrated `HistGradientBoostingClassifier` (gated on >=24 dual-class labelled events with adaptive `min_samples_leaf` and strict separation between `unsupervised_anomaly` scores and `calibrated_probability`). Sequence LSTMs were omitted because event-stream lengths per actor/session are sparse and tabular rolling-window features outperform recurrent models on CPU without inflating footprint.
    - **Deduplicated Detections & Provenance (`service.py`, `graph/sync.py`):** Upserts deduplicated `threat_detections` on `(workspace_id, fingerprint)` with feature attributions (`summarize_feature_attributions`), explicit `ml-risk-v1.0` (`0–100`) risk separate from CVSS/EPSS, immutable triage audit (`detection_triage_events`), and evidence-backed graph `TRIGGERED` (`inferred`) links emitted only when `confidence >= 0.70`, `aegis_risk_score >= 50.0`, and `asset_id` is verified. Model storage filenames (`artifact_filename`) are strictly withheld from API DTOs.
12. **Threat Intelligence Correlation & AI Security Analyst (Phase 8):**
    - **Cross-Signal Correlation Engine (`app.modules.ai_analyst.correlator`):** Combines NVD `CveCatalog`, CISA `KevEntry`, FIRST `EpssScore`, MITRE ATT&CK (`MitreTechnique`, STIX `IntelThreatContext` intrusion sets/campaigns), canonical vulnerabilities, Phase 7 `ThreatDetection` / `SecurityEvent` bursts, and Phase 6 `AttackPath` / `AttackPathChokepoint` topology. Persists deduplicated `threat_correlations` on `(workspace_id, correlation_fingerprint)`, inspects catalog TTL freshness (`stale_warnings`), isolates external feed failures, and strictly separates `verified_intelligence`, `inferred_association`, and `contextual_intelligence` (never asserting attribution from STIX group references).
    - **Workspace-Isolated pgvector RAG (`embedder.py`, `retriever.py`, `sanitizer.py`):** Pre-caches CPU `sentence-transformers/all-MiniLM-L6-v2` (384-d) into `/opt/hf_cache` inside backend/worker images and indexes sanitized chunks into PostgreSQL `knowledge_embeddings` (`Vector(384)`, HNSW cosine index). Filters `workspace_id` before similarity ranking, combines cosine similarity with exact CVE/ATT&CK/citation keyword boosting, neutralizes credential patterns and prompt-injection directives (`[FILTERED_DIRECTIVE]`), and wraps evidence inside untrusted XML `<evidence>` tags.
    - **OpenRouter Abstraction & Citation Grounding (`llm_client.py`, `prompts.py`, `service.py`):** Defaults to **OpenRouter** (`OPENROUTER_API_KEY`, `OPENROUTER_BASE_URL`, `LLM_MODEL` loaded strictly from env vars with `repr=False`, Redis per-user minute rate limits, timeouts, retries), automatically falls back to deterministic `extractive_fallback` synthesis when credentials are unconfigured or upstream fails, returns `insufficient_evidence` when no workspace chunks meet threshold, audits LLM citations (`verify_response_grounding`) to strip unverified tags and flag ungrounded CVE/ATT&CK mentions, and supports SSE streaming + Markdown export.
13. **Security Simulation, Investigation Casework, Evidence & Reporting (Phase 9):**
    - **Non-Destructive Simulation Engine (`app.modules.simulations.engine`):** Copies workspace `GraphNode`, `GraphEdge`, `VulnerabilityFinding`, `Asset`, `EntryPointClassification`, and `CrownJewelDesignation` rows into detached in-memory dataclasses (`_Sim*`), applies scenario changes (`remediate_vulnerabilities`, `isolate_asset`, `restrict_network_connection`, `remove_permission_edge`, `apply_security_control`, `reduce_asset_exposure`, `composite`) on a deep copy, and recalculates attack paths and chokepoint deltas (`paths_eliminated`, `paths_reduced_risk`, `newly_exposed_paths`, explicit assumptions/limitations) **without ever mutating production DB records**.
    - **Investigation & Evidence Vault (`app.modules.investigations`, `app.modules.evidence`):** Workspace-scoped `investigations` link existing canonical assets, findings, vulnerabilities, attack paths, detections, correlations, AI analyst sessions, simulations, and evidence without duplicating entities, alongside immutable timelines (`investigation_activities`) and optional AI Analyst case summarization. Evidence uploads block executables/ELF/PE/Mach-O magic bytes, enforce `MAX_EVIDENCE_UPLOAD_BYTES` (10 MB default), prevent path traversal via `.resolve().is_relative_to(...)`, record `SHA-256` hashes, verify file integrity against stored hashes (explicitly without claiming third-party legal forensic certification), and track immutable `evidence_custody_events`.
    - **Evidence-Backed Reporting (`app.modules.reports`):** Queries live workspace database tables across 7 report types (`workspace_posture`, `vulnerability_remediation`, `attack_path_exposure`, `threat_detection_analytics`, `threat_intel_correlation`, `investigation_report`, `simulation_comparison`), explicitly separating `verified_facts`, `inferred_signals`, and `simulated_results`, with structured JSON, Markdown, and pure-Python ReportLab PDF export (supporting Celery async tasks `aegisgraph.run_security_simulation` and `aegisgraph.generate_security_report`).

## Frontend Design Principles

1. **Hybrid Enterprise Visual System**: `index.html` and `frontend/src/design-system/tokens.css` enforce a single unified hybrid theme (no theme switcher): deep navy/dark navigation chrome (`Sidebar`, `TopBar`), soft off-white workspace canvas (`#F4F6FA`) with crisp white cards (`#FFFFFF`) and restrained shadows, and a high-contrast dark charcoal graph canvas (`#0B111E`) for the Cytoscape.js Attack Graph Explorer.
2. **Centralized Typed API Client (`frontend/src/lib/api/client.ts`)**: Reads `VITE_API_BASE_URL`, enforces request timeouts, parses backend `error` envelopes into `ApiClientError`, provides authenticated binary blob downloads (`apiDownloadBlob`), and allows `503` health payloads to surface live dependency errors in the UI.
3. **Interactive Graph, Attack Path, ML, AI Analyst & Phase 9 Views (`frontend/src/features/graph/`, `attackPaths/`, `mlAnalytics/`, `intelligence/`, `analyst/`, `simulations/`, `investigations/`, `evidence/`, `reports/`):** `GraphExplorerPage`, `AttackPathsPage`, `AttackPathDetailPage`, `MlAnalyticsPage`, `DetectionDetailPage`, `ThreatIntelligencePage`, `AiAnalystPage`, `SimulationsPage`, `InvestigationsPage`, `InvestigationDetailPage`, `EvidencePage`, and `ReportsPage` operate within the unified hybrid shell (`TopBar`, `Sidebar`, `Tabs`, `MetricCard`).
