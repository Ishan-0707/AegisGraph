# AegisGraph Implementation Log

This log records phase completions, architectural decisions, database migrations, and verified test results across the AegisGraph build.

---

## Phase 1: Project Foundation & Design System (Completed — 2026-12-11)

- **Scope Delivered:**
  - Monorepo scaffold (`frontend/`, `backend/`, `docs/`, `infrastructure/`, `tests/`, `.github/workflows/ci.yml`), `docker-compose.yml`, `.env.example`, `.gitignore`.
  - Docker Compose services: PostgreSQL 16 (`pgvector/pgvector:pg16` on host port `5434` to avoid existing host Postgres services on `5432`/`5433`), Redis 7 (`redis:7-alpine`), and Python 3.12 FastAPI backend (`8000`).
  - Backend core (`config.py`, `database.py`, `redis_client.py`, `logging.py`, `exceptions.py`) with live `GET /health`, `GET /api/v1/health`, and `GET /api/v1/system/info` probes.
  - Alembic revision `0001_initial_foundation` enabling `pgvector` and creating `system_metadata`.
  - Dark-mode-only React + Vite + TypeScript + Tailwind + Recharts enterprise shell (`AppShell`, `Sidebar`, `TopBar`, `Breadcrumbs`, `PageHeader`, `MetricCard`, `SurfaceCard`, `StatusBadge`, `DataTable`, `NotificationDrawer`, `ErrorBoundary`, `LoadingState`/`ErrorState`/`EmptyState`, Foundation Preview & System Health views).
- **Commits (`main`):** `b750080`, `75a675c`, `e8256e6`, `a61f5e2`, `eb84243`.

---

## Phase 2: Authentication, Workspaces & Asset Management (Completed — 2026-12-11)

- **Scope Delivered:**
  - **Authentication & Token Lifecycle (`app/modules/auth/`):**
    - Argon2id password hashing (`argon2-cffi`) with password policy enforcement (`>= 10` chars, mixed case, digit/symbol).
    - Short-lived HS256 JWT access tokens (`15m` default, held in React memory only) paired with `HttpOnly`, `SameSite=Lax`, path-scoped (`/api/v1/auth`) refresh cookies (`7d` default).
    - Server-side refresh token rotation and reuse detection (`refresh_tokens` table storing SHA-256 hashes); logout revokes active session tokens and clears the cookie.
    - Registration auto-provisions an initial default workspace (`Owner` role) and supports switching default workspace via `PATCH /api/v1/auth/me/default-workspace`.
  - **Workspaces & RBAC (`app/modules/workspaces/`, `app/modules/auth/rbac.py`):**
    - Multi-workspace CRUD, archival (`is_archived`), permanent deletion safeguard (must archive first; cannot archive sole active workspace), and member role management (`owner`, `admin`, `analyst`, `viewer`).
    - Centralized `Permission` matrix enforced via `require_permission(...)`; non-members receive `404` (preventing tenant ID enumeration); last-owner demotion/removal blocked (`409`).
  - **Asset Inventory (`app/modules/assets/`):**
    - Manual cybersecurity asset registration across 8 categories (`server`, `workstation`, `cloud_resource`, `application`, `database`, `network_device`, `repository`, `other`), 6 environments, 4 criticalities, IPv4/IPv6 validation, normalized tags, search, filtering, pagination, workspace summary counts, and partial unique indexes preventing duplicate active names/hostnames per workspace.
  - **Security Audit Logging (`app/modules/audit/`):**
    - Immutable `audit_logs` capturing actor, workspace, action, resource, outcome, `request_id`, client IP, and recursively sanitized metadata (`[REDACTED]` for secret/token/password keys). Restricted to `Owner` and `Admin`.
  - **Frontend Screens (`frontend/src/features/`):**
    - `/login`, `/register`, `ProtectedRoute` with transparent refresh-cookie session hydration on page reload, `TopBar` workspace switcher & sign-out, `/workspaces`, `/workspaces/settings`, `/workspaces/members`, `/assets`, `/assets/:assetId`, `/audit-logs`, and updated `/` overview.
- **Database Migration:** `0002_auth_workspaces_assets` (`users`, `refresh_tokens`, `workspaces`, `workspace_memberships`, `assets`, `audit_logs`).
- **Verification Results (2026-12-11):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Backend `pytest -v` (`RUN_INFRA_TESTS=1`): **27 passed in 3.95s** (config, security/Argon2/JWT unit, RBAC/sanitizer unit, health/system-info, live Postgres/pgvector/Redis + Alembic `upgrade -> downgrade -> upgrade`, and Phase 2 auth/RBAC/tenant-isolation/asset/audit integration tests).
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**13 passed across 4 test files**), and `npm run build`: all passed.
  - Root infra tests (`tests/infra/test_compose_foundation.py`): **2 passed**.

---

## Phase 4: Vulnerability & Threat Intelligence (Completed — 2026-12-12)

- **Scope Delivered:**
  - **External Threat Intelligence Clients (`app/modules/vuln_intel/clients/`):**
    - Centralized `AsyncIntelHttpClient` with configurable timeouts, `Retry-After` respect on `429`/`503`, exponential backoff, and strict secret redaction (`NVD_API_KEY`).
    - **NVD (`nvd.py`):** CVE 2.0 lookup & pagination, CVSS v3.1/v3.0/v4/v2 extraction, CWE/CPE/reference extraction, graceful `not_found` handling.
    - **CISA KEV (`kev.py`):** Official JSON catalog ingestion (`1,825` live entries verified) with `date_added`, `due_date`, ransomware flag, and required action; explicitly framed as wild-exploitation signal rather than proof of asset compromise.
    - **FIRST EPSS (`epss.py`):** Batched probability & percentile ingestion keeping probability distinct from percentile, persisting historical `epss_observations` per `score_date`.
    - **MITRE ATT&CK (`attack.py`):** STIX Enterprise ATT&CK bundle client + conservative CWE-to-ATT&CK crosswalk baseline (only defensible relationships with explicit rationale; zero speculative mappings).
  - **Deterministic Deduplication & Explainable Prioritization (`dedup.py`, `prioritizer.py`):**
    - Database-enforced unique `(workspace_id, fingerprint)` (`uq_vuln_findings_ws_fingerprint`) with PostgreSQL `ON CONFLICT` concurrency safety and idempotent `vulnerability_observations` evidence preservation across scanners (`osv-scanner` + `trivy`).
    - Transparent `v1.0` composite risk scoring (`0–100`: Base CVSS/Severity `35` + EPSS `25` + KEV `20` + Asset Context `15` + Evidence/Remediation `5`) keeping raw scores separate, surfacing `missing_signals`, classifying `Critical`/`High`/`Medium`/`Low`/`Unrated`, and recalculating automatically when enrichment or asset criticality changes.
  - **Triage, Celery Sync & APIs (`router.py`, `service.py`, `tasks.py`, `auth/rbac.py`):**
    - Lifecycle workflow (`new`, `acknowledged`, `in_progress`, `resolved`, `accepted_risk`, `false_positive`) with state-transition validation, mandatory risk-acceptance justification, workspace-member assignment checks, investigation notes, chronological `vulnerability_triage_events`, and `audit_logs` emission (`VULN_READ`, `VULN_TRIAGE`, `INTEL_SYNC`).
    - Celery worker task `aegisgraph.run_intel_sync` registered alongside `aegisgraph.run_scan_job` + automatic post-scan dedup/enrichment dispatch.
  - **Frontend Screens (`frontend/src/features/vulnerabilities/`):**
    - `/vulnerabilities` Dashboard & Explorer (KPI bar, Recharts Priority & EPSS distributions, provider sync health & degraded-provider banners, multi-facet filters, sorting, pagination).
    - `/vulnerabilities/:vulnId` Detail & Triage Workbench (NVD CVSS/CPEs/references, CISA KEV warning, EPSS probability vs percentile, priority signal breakdown, ATT&CK technique cards, merged scanner observations, and triage/assignment/notes controls).
- **Database Migration:** `0004_vuln_threat_intel` (`cve_catalog`, `kev_entries`, `epss_scores`, `epss_observations`, `mitre_techniques`, `intel_sync_runs`, `vulnerability_findings`, `vulnerability_observations`, `vulnerability_attack_techniques`, `vulnerability_triage_events` + deterministic Phase 3 backfill), verified downgrade to `0003_security_ingestion_scans` and upgrade to `head`.
- **Verification Results (2026-12-12):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Worker `pytest -v` (`RUN_INFRA_TESTS=1`): **42 passed, 0 failed in 27.56s** (NVD/KEV/EPSS/ATT&CK client unit tests, prioritization/fingerprinting unit tests, Phase 4 dedup/cache/partial-outage/triage/RBAC/isolation integration tests, plus all Phase 1–3 tests).
  - Backend API container `pytest -v` (`RUN_INFRA_TESTS=1`): **41 passed, 1 skipped** (`test_real_scanner_binaries_execute_when_installed` skipped on API image).
  - Live external feed probe inside Docker: verified FIRST EPSS (`CVE-2021-44228` `0.99999`), CISA KEV (`1,825` entries), and NIST NVD (`10.0 critical`) live responses.
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**15 passed across 6 test files**), and `npm run build`: all passed.
  - Root infra tests (`tests/infra/test_compose_foundation.py`): **2 passed**.
- **Pending Verification Note:** Integrated-browser automated check could not connect to Chrome DevTools (`DevToolsActivePort` port `9222` inactive); recorded as pending browser verification without modifying auth controls.

---

## Phase 3: Security Ingestion & Assessment Engine (Completed — 2026-12-11)

- **Scope Delivered:**
  - **Worker Infrastructure (`backend/Dockerfile.worker`, `docker-compose.yml`, `app/core/celery_app.py`):**
    - Dedicated Celery worker image (`agesisgraph-worker`) shipping real scanner binaries (`semgrep` `1.189.0`, `osv-scanner` `2.7.1`, `trivy` `0.77.0`) plus `git`, backed by Redis broker/result store and shared named volumes (`aegisgraph_ingestion_data`, `aegisgraph_trivy_cache`).
    - Worker startup publishes live binary probe metadata to Redis (`aegisgraph:scanner_capabilities`) for observability.
    - Resolved `kombu` 5.7.0 Redis transport incompatibility by updating `redis>=6.4.0,<8.0.0` (`7.4.1`) and `celery[redis]>=5.5.0,<6.0.0` (`5.7.0`) in `backend/pyproject.toml`.
  - **Safe Ingestion & Validation (`app/modules/ingestion/validators.py`):**
    - Supports single file upload (`file_upload`), archive upload (`archive_upload` for `.zip`/`.tar.gz`/`.tgz`/`.tar`), CycloneDX & SPDX JSON SBOMs (`sbom_upload`), pre-generated scanner report JSONs (`scanner_report_upload` for Semgrep JSON/SARIF, OSV JSON, Trivy JSON), and authorized HTTPS repositories (`repository` with `ALLOWED_REPO_HOSTS`, private/loopback IP/DNS SSRF guards, and `git_ref` validation).
    - Blocks empty/oversized payloads, executable binaries (ELF/PE/Mach-O/shebang scripts), ZIP/TAR path traversal, symlinks/special devices, and uncompressed bomb limits.
  - **Real Scanner Execution & Normalization (`app/modules/ingestion/scanners.py`, `parsers.py`, `tasks.py`, `rules/aegisgraph_security.yml`):**
    - Executes `semgrep` (`--config <local rules>` offline-safe), `osv-scanner` (`scan source --format json`), and `trivy` (`fs`/`sbom` `--format json`) with `shell=False`, POSIX process-group kill on timeout, stderr/stdout secret redaction, and Celery retry handling (`OperationalError`).
    - Normalizes findings into `security_findings` and software inventory into `asset_packages` while preserving original scanner provenance (`scanner_version`, `raw_source_ref`, `fingerprint`).
  - **Workspace-Scoped APIs & RBAC (`app/modules/ingestion/router.py`, `service.py`, `auth/rbac.py`):**
    - `GET /api/v1/workspaces/{id}/scanners`, `POST /artifacts/upload`, `POST /artifacts/repository`, `GET /artifacts`, `POST /scans`, `GET /scans`, `GET /scans/{scan_id}`, `POST /scans/{scan_id}/cancel`, `GET /findings`, `GET /findings/{finding_id}`, `GET /packages`.
    - Enforces `ARTIFACT_UPLOAD`, `SCAN_CREATE`, `SCAN_CANCEL`, `SCAN_READ`, and `FINDING_READ` permissions per workspace role (`Viewer` read-only; `Analyst`/`Admin`/`Owner` operational).
  - **Frontend Screens (`frontend/src/features/scans/ScansPage.tsx`, `frontend/src/features/findings/FindingsPage.tsx`, `FindingDetailPage.tsx`):**
    - Added `/scans` (worker/scanner readiness cards, artifact upload & HTTPS repo ingestion forms, scanner checkboxes, live polling scan history, inspection modal, scan cancellation), `/findings` (severity/scanner/status filtering, severity & scanner summary breakdown, pagination), `/findings/:findingId` (evidence snippet, identifiers, provenance, remediation), and updated `/` dashboard readiness summary.
- **Database Migration:** `0003_security_ingestion_scans` (`ingestion_artifacts`, `scan_jobs`, `scanner_executions`, `asset_packages`, `security_findings`), verified downgrade to `0002_auth_workspaces_assets` and upgrade to `head`.
- **Verification Results (2026-12-11):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Worker `pytest -v` (`RUN_INFRA_TESTS=1`): **36 passed in 21.32s** (including live real-binary Semgrep + Trivy execution, Celery ORM metadata registration test, Phase 3 API lifecycle/RBAC/isolation integration, and full Phase 1–2 suites).
  - Backend API container `pytest -v` (`RUN_INFRA_TESTS=1`): **35 passed, 1 skipped** (binary-only test skipped on API image without scanner binaries).
  - Live HTTP API -> Redis -> Celery `worker` -> real `semgrep` `1.189.0` -> PostgreSQL end-to-end smoke check: completed with 2 real Semgrep findings normalized and persisted.
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**14 passed across 5 test files**), and `npm run build`: all passed.
  - Root infra tests (`tests/infra/test_compose_foundation.py`): **2 passed**.

---

## Phase 4: Vulnerability & Threat Intelligence (Completed — 2026-12-12)

- **Scope Delivered:**
  - **External Threat Intelligence Clients (`app/modules/vuln_intel/clients/`):**
    - Centralized `AsyncIntelHttpClient` with configurable timeouts, `Retry-After` respect on `429`/`503`, exponential backoff, and strict secret redaction (`NVD_API_KEY`).
    - **NVD (`nvd.py`):** CVE 2.0 lookup & pagination, CVSS v3.1/v3.0/v4/v2 extraction, CWE/CPE/reference extraction, graceful `not_found` handling.
    - **CISA KEV (`kev.py`):** Official JSON catalog ingestion (`1,825` live entries verified) with `date_added`, `due_date`, ransomware flag, and required action; explicitly framed as wild-exploitation signal rather than proof of asset compromise.
    - **FIRST EPSS (`epss.py`):** Batched probability & percentile ingestion keeping probability distinct from percentile, persisting historical `epss_observations` per `score_date`.
    - **MITRE ATT&CK (`attack.py`):** STIX Enterprise ATT&CK bundle client + conservative CWE-to-ATT&CK crosswalk baseline (only defensible relationships with explicit rationale; zero speculative mappings).
  - **Deterministic Deduplication & Explainable Prioritization (`dedup.py`, `prioritizer.py`):**
    - Database-enforced unique `(workspace_id, fingerprint)` (`uq_vuln_findings_ws_fingerprint`) with PostgreSQL `ON CONFLICT` concurrency safety and idempotent `vulnerability_observations` evidence preservation across scanners (`osv-scanner` + `trivy`).
    - Transparent `v1.0` composite risk scoring (`0–100`: Base CVSS/Severity `35` + EPSS `25` + KEV `20` + Asset Context `15` + Evidence/Remediation `5`) keeping raw scores separate, surfacing `missing_signals`, classifying `Critical`/`High`/`Medium`/`Low`/`Unrated`, and recalculating automatically when enrichment or asset criticality changes.
  - **Triage, Celery Sync & APIs (`router.py`, `service.py`, `tasks.py`, `auth/rbac.py`):**
    - Lifecycle workflow (`new`, `acknowledged`, `in_progress`, `resolved`, `accepted_risk`, `false_positive`) with state-transition validation, mandatory risk-acceptance justification, workspace-member assignment checks, investigation notes, chronological `vulnerability_triage_events`, and `audit_logs` emission (`VULN_READ`, `VULN_TRIAGE`, `INTEL_SYNC`).
    - Celery worker task `aegisgraph.run_intel_sync` registered alongside `aegisgraph.run_scan_job` + automatic post-scan dedup/enrichment dispatch.
  - **Frontend Screens (`frontend/src/features/vulnerabilities/`):**
    - `/vulnerabilities` Dashboard & Explorer (KPI bar, Recharts Priority & EPSS distributions, provider sync health & degraded-provider banners, multi-facet filters, sorting, pagination).
    - `/vulnerabilities/:vulnId` Detail & Triage Workbench (NVD CVSS/CPEs/references, CISA KEV warning, EPSS probability vs percentile, priority signal breakdown, ATT&CK technique cards, merged scanner observations, and triage/assignment/notes controls).
- **Database Migration:** `0004_vuln_threat_intel` (`cve_catalog`, `kev_entries`, `epss_scores`, `epss_observations`, `mitre_techniques`, `intel_sync_runs`, `vulnerability_findings`, `vulnerability_observations`, `vulnerability_attack_techniques`, `vulnerability_triage_events` + deterministic Phase 3 backfill), verified downgrade to `0003_security_ingestion_scans` and upgrade to `head`.
- **Verification Results (2026-12-12):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Worker `pytest -v` (`RUN_INFRA_TESTS=1`): **42 passed, 0 failed in 27.56s** (NVD/KEV/EPSS/ATT&CK client unit tests, prioritization/fingerprinting unit tests, Phase 4 dedup/cache/partial-outage/triage/RBAC/isolation integration tests, plus all Phase 1–3 tests).
  - Backend API container `pytest -v` (`RUN_INFRA_TESTS=1`): **41 passed, 1 skipped** (`test_real_scanner_binaries_execute_when_installed` skipped on API image).
  - Live external feed probe inside Docker: verified FIRST EPSS (`CVE-2021-44228` `0.99999`), CISA KEV (`1,825` entries), and NIST NVD (`10.0 critical`) live responses.
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**15 passed across 6 test files**), and `npm run build`: all passed.
  - Root infra tests (`tests/infra/test_compose_foundation.py`): **2 passed**.


---

## Phase 5: Graph Infrastructure & Relationship Intelligence (Completed — 2026-12-12)

- **Scope Delivered:**
  - **PostgreSQL Knowledge Graph Persistence (`app/modules/graph/models.py`, `alembic/versions/0005_graph_infrastructure.py`):**
    - Added workspace-scoped `graph_nodes`, `graph_edges`, and `graph_sync_runs` with uniqueness constraints (`uq_graph_nodes_ws_key`, `uq_graph_edges_ws_src_tgt_type`), check constraints on 13 relationship types, `observed|inferred` classification, `[0, 1]` confidence bounds, and cascade-safe workspace foreign keys.
  - **Idempotent Factual Synchronization (`app/modules/graph/sync.py`):**
    - Deterministic `ON CONFLICT DO UPDATE` upserts connecting `workspace`, `asset`, `repository`, `software_package`, `vulnerability`, `finding`, `detection`, `user`, `identity`, `network_address`, and `sensitive_resource` entities strictly from verified Phase 2–4 records (`workspaces`, `assets`, `asset_packages`, `vulnerability_findings`, `vulnerability_observations`, `security_findings`, `security_artifacts`, `workspace_memberships`, `users`).
    - Explicitly classifies observed vs inferred links (`HAS_ASSET`, `RUNS_PACKAGE`, `HAS_VULNERABILITY`, `AFFECTED_BY`, `TRIGGERED`, `OBSERVED_ON`, `CONTAINS`, `AUTHENTICATES_TO` as `observed`; IP `CONNECTS_TO` and declared `business_owner` `ASSOCIATED_WITH` / `HAS_PERMISSION` as `inferred`), deactivates stale nodes/edges on asset archival/removal, and emits zero fabricated network or access links.
  - **NetworkX Analytics (`app/modules/graph/analytics.py`):**
    - Workspace-isolated `networkx.DiGraph` engine implementing `compute_graph_overview`, `compute_centrality_analytics` (degree + deterministic sampled betweenness `k<=100`, `seed=42`), `compute_connected_components`, bounded `extract_k_hop_neighborhood`, and `compute_blast_radius`, with explicit methodology notes and deferred Phase 6 attack-path risk scoring.
  - **RBAC, Celery Task & APIs (`app/modules/graph/router.py`, `service.py`, `tasks.py`, `app/modules/auth/rbac.py`):**
    - Added `GRAPH_READ` (all roles) and `GRAPH_SYNC` (Owner/Admin/Analyst) permissions, Celery task `aegisgraph.run_graph_sync`, and `/api/v1/workspaces/{workspace_id}/graph/*` endpoints (`overview`, `visualization`, `nodes`, `nodes/{id}`, `nodes/{id}/neighborhood`, `nodes/{id}/blast-radius`, `edges`, `edges/{id}`, `entities/{type}/{source_id}/relationships`, `analytics/centrality`, `analytics/components`, `sync-runs`, `sync`) plus `GRAPH_SYNC` audit logging.
  - **Frontend Hybrid Visual System & Attack Graph Explorer (`frontend/src/design-system/`, `frontend/src/features/graph/`):**
    - Transitioned shared tokens and components to the unified **Hybrid Enterprise Visual System** (deep navy navigation chrome, soft off-white `#F4F6FA` workspace with white cards, deep charcoal `#0B111E` Cytoscape graph canvas, no theme switcher).
    - Built `/graph` (`GraphExplorerPage`, `CytoscapeCanvas`, `frontend/src/lib/api/graph.ts`) featuring color-coded entity nodes, solid (`observed`) vs dashed (`inferred`) edges, zoom/pan/fit/reset controls, entity/edge filters, k-hop expansion, centrality/component analytics panels, selected entity & edge inspection with cross-links to Assets/Vulnerabilities, and live Sync Graph triggers.
- **Database Migration:** `0005_graph_infrastructure` (`graph_nodes`, `graph_edges`, `graph_sync_runs`), verified downgrade to `0004_vuln_threat_intel` and upgrade to `head`.
- **Verification Results (2026-12-12):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Worker `pytest -v` (`RUN_INFRA_TESTS=1`): **45 passed, 0 failed in 22.13s** (empty graph & NetworkX analytics unit tests, Phase 5 sync/idempotency/archival/k-hop/blast-radius/RBAC/isolation integration tests, plus all Phase 1–4 tests).
  - Backend API container `pytest -v` (`RUN_INFRA_TESTS=1`): **44 passed, 1 skipped in 15.30s** (`test_real_scanner_binaries_execute_when_installed` skipped on API image).
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**16 passed across 7 test files**), and `npm run build`: all passed.
  - Root infra tests (`tests/infra/test_compose_foundation.py`): **2 passed**.


---

## Phase 6: Attack Path Analysis & Risk Engine + Frontend Experience Modernization (Completed — 2026-12-12)

- **Scope Delivered:**
  - **Phase 6A — Attack Path Analysis & Risk Engine (`app/modules/attack_paths/`, `alembic/versions/0006_attack_paths_risk_engine.py`):**
    - Persistent workspace-scoped schema (`entry_point_classifications`, `crown_jewel_designations`, `attack_path_analysis_runs`, `attack_paths`, `attack_path_steps`, `attack_path_chokepoints`, `attack_path_remediations`), reversible `0006` migration verified via `downgrade -> upgrade`, RBAC permissions (`ATTACK_PATH_READ`, `ATTACK_PATH_MANAGE`), and audit trail events.
    - Entry-point auto-detection (`pathfinder.py`) matching explicit exposure tags, KEV findings, high-priority CVEs, and open apps (never inferring internet exposure from IP alone); Crown-jewel designations preserving manual control and never auto-marking all production assets.
    - Bounded NetworkX discovery excluding `workspace` hub pivots, preserving `observed` vs `inferred` transitions, preconditions, limitations, deterministic scoring (`ap-risk-v1.0` keeping raw CVSS/EPSS separate), shared chokepoint ranking (`chokepoints.py`), and non-destructive `evidence_supported` vs `best_practice` remediations.
    - Celery task `aegisgraph.run_attack_path_analysis` + full `/api/v1/workspaces/{workspace_id}/attack-paths/*` REST APIs.
  - **Phase 6B — Frontend Visual Upgrade & Experience Modernization (`frontend/src/`):**
    - Upgraded shared enterprise components (`MetricCard`, `SurfaceCard`, `DataTable`, `PageHeader`, `Button`, `Tabs`) and modernized `Sidebar` (active tenant footer, left indicator pill) & `TopBar` (global jump search bar, User Profile dropdown menu, notification shortcuts) while strictly retaining the approved hybrid dark-chrome / off-white-workspace / dark-canvas palette with zero theme switcher.
    - Built flagship **Attack Path Explorer & Dashboard** (`/attack-paths`: interactive dark Cytoscape.js canvas highlighting multi-hop chains, entry-point & crown-jewel node shapes/borders, solid vs dashed edges, Recharts risk distribution, chokepoints table, remediations, and entry-point/crown-jewel governance) plus **Attack Path Detail & Investigation Workbench** (`/attack-paths/:pathId`), and modernized Control Overview quick-launch cards.
- **Verification Results (2026-12-12):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Worker `pytest -v` (`RUN_INFRA_TESTS=1`): **49 passed, 0 failed in 24.68s** (including Phase 6A scoring/ORM unit tests, Phase 6 end-to-end discovery/scoring/chokepoint/remediation/RBAC/isolation integration tests, plus all Phase 1–5 suites).
  - Backend API container `pytest -v` (`RUN_INFRA_TESTS=1`): **48 passed, 1 skipped in 21.41s** (`test_real_scanner_binaries_execute_when_installed` skipped on API image).
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**17 passed across 8 test files**), and `npm run build`: all passed.
  - Alembic downgrade `0006 -> 0005 -> upgrade head`, `docker compose config --quiet`, root infra tests (**2 passed**), and live HTTP `200` checks: all verified.
  - Browser QA note: Chrome DevTools remote debugging was not active (`DevToolsActivePort` missing), recorded as pending live-browser verification.


---

## Local Demo Account & Development-Only Auto Sign-In (Completed — 2026-12-12)

- **Scope Delivered:**
  - **Config & Strict Production Safeguards (`app/core/config.py`, `.env.example`, `docker-compose.yml`):**
    - Added `DEMO_SEED_ENABLED`, `DEV_AUTO_LOGIN_ENABLED`, `DEMO_USER_EMAIL` (`demo@aegisgraph.example`), `DEMO_USER_PASSWORD` (`repr=False`), `DEMO_USER_FULL_NAME`, and `DEMO_WORKSPACE_NAME`.
    - Validator rejects `dev_auto_login_enabled=true` or `demo_seed_enabled=true` whenever `APP_ENV` is `staging` or `production`; runtime helper enforces `APP_ENV == "development"` and `DEV_AUTO_LOGIN_ENABLED == True`.
  - **Idempotent Demo Seed Bootstrap (`app/modules/auth/demo_seed.py`, `app/main.py`):**
    - PostgreSQL advisory-locked bootstrap creates `demo@aegisgraph.example` with Owner membership on `AegisGraph Demo Environment` (`slug="aegisgraph-demo"`) and populates realistic seeded assets (`demo-seed` tagged), SBOM scan/findings, canonical KEV/EPSS vulnerabilities, knowledge graph topology, Tier-1 crown jewel, and pre-computed attack paths, clearly distinguished from live observations.
  - **Auto Sign-In Flow (`app/modules/auth/router.py`, `service.py`, `frontend/src/features/auth/AuthContext.tsx`, `frontend/src/lib/api/auth.ts`):**
    - `POST /api/v1/auth/dev-auto-login` returns `404` unless `APP_ENV=development` and `DEV_AUTO_LOGIN_ENABLED=true`, issues real JWT access tokens + rotated `HttpOnly` refresh cookies, logs `auth.dev_auto_login.success` without credentials, and lets `AuthContext` preserve sessions across reloads, avoid auto-login loops after explicit logout (`sessionStorage` flag), and keep normal login/registration intact.
- **Verification Results (2026-12-12):**
  - `ruff check app tests`: passed (`0` errors).
  - Worker `pytest -v` (`RUN_INFRA_TESTS=1`): **51 passed, 0 failed**.
  - Backend API `pytest -v` (`RUN_INFRA_TESTS=1`): **50 passed, 1 skipped**.
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**18 passed across 9 test files**), and `npm run build`: all passed.
  - Live HTTP verification: `POST /api/v1/auth/dev-auto-login` -> `200`, `POST /api/v1/auth/refresh` -> `200`, `demo@aegisgraph.example` (`owner` on `aegisgraph-demo`, `3` attack paths), `http://localhost:5173/` -> `200`.

---

## Phase 7: ML/DL Threat Detection & Behavioral Analytics (Completed — 2026-12-12)

- **Scope Delivered:**
  - **Telemetry Ingestion & Chronological Feature Engineering (`app/modules/ml_detection/features.py`, `service.py`):**
    - Normalized `security_events` ingestion via JSON batch (`POST /telemetry/ingest`), bounded CSV upload (`POST /telemetry/ingest-csv`, max 2 MB / 500 rows), and audit log sync (`POST /telemetry/sync-audit`), with secret key redaction (`[REDACTED]`) and deterministic deduplication on `(workspace_id, event_fingerprint)`.
    - Leakage-free 14-feature pipeline (`ml-feat-v1.0`) combining backward-only trailing 24h actor and 1h asset windows, UTC off-hours indicators, explicit missing-field sparsity ratios, and asset criticality / KEV / open-vulnerability context.
  - **Scikit-learn & CPU PyTorch Pipeline (`sklearn_models.py`, `pytorch_models.py`):**
    - Reproducible chronological 60/20/20 split training & held-out evaluation for `IsolationForest` (`unsupervised_anomaly`), CPU-only PyTorch `14-10-5-10-14` `TabularAutoencoder` (`unsupervised_anomaly`), and Platt-calibrated `HistGradientBoostingClassifier` (`calibrated_probability`, adaptive `min_samples_leaf`, gated on >=24 dual-class labelled samples).
    - Intentionally omitted sequence LSTMs because per-actor/session sequences are sparse relative to tabular rolling behavioral windows on CPU. Explicitly surfaces `insufficient_data` when sample counts or dual-class labels are absent rather than claiming misleading accuracy.
  - **Detection Engine, Behavioral Analytics & Graph Integration (`analytics.py`, `tasks.py`, `router.py`, `graph/sync.py`, `demo_seed.py`):**
    - Workspace-scoped `/telemetry/*` and `/ml/*` APIs enforcing `TELEMETRY_READ`, `TELEMETRY_INGEST`, `ML_READ`, and `ML_OPERATE` RBAC, `404` non-enumerating tenant isolation, and Celery tasks `aegisgraph.run_ml_training` + `aegisgraph.run_ml_detection`.
    - Deduplicated `ThreatDetection` lifecycle (`uq_threat_detections_ws_fp`), explainable `ml-risk-v1.0` (`0–100`) scoring strictly separated from CVSS/EPSS, immutable `DetectionTriageEvent` + `AuditLog` auditability, and evidence-backed `TRIGGERED` (`inferred`) graph sync edges restricted to `confidence >= 0.70`, `aegis_risk_score >= 50.0`, and verified `asset_id` links.
    - Detection records keep unsupervised anomaly scores separate from calibrated classifier probabilities, including when both model types score the same event.
    - Extended local `demo_seed.py` with 36 labeled `is_synthetic=True` demo telemetry events across benign daytime and anomalous off-hours bursts, pre-trained baseline models, and scored demo detections.
  - **Frontend Screens (`frontend/src/features/mlAnalytics/`):**
    - Built `/ml-analytics` (`MlAnalyticsPage`: Threat Detections Explorer with multi-facet filters, Behavioral Analytics tab with Recharts 24h UTC/timeline/severity charts & insufficient-data banner, Model Registry & Evaluation tab, Audit Telemetry sync & JSON batch ingest drawer) and `/ml-analytics/:detectionId` (`DetectionDetailPage`: Recharts feature attribution chart, signal-provenance disclaimer, linked Asset/Vulnerability/Attack Path cross-links, and analyst triage form + history), preserving the unified hybrid visual system.
- **Database Migration:** `0007_ml_threat_detection` (`security_events`, `ml_training_runs`, `ml_model_versions`, `threat_detections`, `detection_triage_events`), verified downgrade to `0006_attack_paths_risk_engine` and upgrade to `head`.
- **Verification Results (2026-12-12):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Worker `pytest -v` (`RUN_INFRA_TESTS=1`): **55 passed, 0 failed in 43.71s** (Phase 7 unit tests for leakage-free features & reproducible sklearn/PyTorch training, live Postgres Phase 7 integration/RBAC/correlation/graph-sync tests, plus full Phase 1–6 suite).
  - Alembic downgrade `0007_ml_threat_detection -> 0006_attack_paths_risk_engine` and `upgrade head`: passed.
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**21 passed across 10 test files**), and `npm run build`: all passed.
  - Root infra validation (`docker compose config --quiet`, `tests/infra/test_compose_foundation.py`): **2 passed**.
  - Live API verification on seeded workspace: `hist_gradient_boosting` held-out test metrics `F1=1.0`, `ROC-AUC=1.0`, `FPR=0.0`; `isolation_forest` `F1=0.8`, `ROC-AUC=1.0`, `FPR=0.0`; `pytorch_autoencoder` `F1=1.0`, `ROC-AUC=1.0`, `train_final_mse=0.232346`.

---

## Phase 8: Threat Intelligence Correlation & AI Security Analyst (Completed — 2026-12-12)

- **Scope Delivered:**
  - **Threat Intelligence Correlation Engine (`app/modules/ai_analyst/correlator.py`, `IntelThreatContext`, `ThreatCorrelation`):**
    - Correlates NVD, CISA KEV, FIRST EPSS, MITRE ATT&CK (`MitreTechnique` + optional MITRE STIX `intrusion-set`/`campaign` reference links via `fetch_stix_threat_contexts`), canonical vulnerabilities, Phase 7 ML detections & failure bursts, and Phase 6 attack paths / chokepoints.
    - Deduplicates correlations on `(workspace_id, correlation_fingerprint)`, computes weighted confidence, tracks provider catalog freshness / `stale_warnings`, handles upstream feed outages gracefully, and strictly separates `verified_intelligence`, `inferred_association`, and `contextual_intelligence`.
  - **pgvector + SentenceTransformers RAG & Prompt-Injection Defense (`embedder.py`, `retriever.py`, `sanitizer.py`):**
    - Pre-cached CPU `sentence-transformers/all-MiniLM-L6-v2` (384-d) inside both `Dockerfile` and `Dockerfile.worker` (`/opt/hf_cache`), indexing sanitized workspace assets, vulnerabilities, scanner findings, attack paths, ML detections, correlations, and ATT&CK records into `knowledge_embeddings` (`Vector(384)`, HNSW `vector_cosine_ops` index).
    - Hybrid workspace-isolated retrieval (cosine similarity + exact CVE/ATT&CK/citation boost + relevance threshold), redacting credential patterns, neutralizing prompt-injection directives (`sanitized_injection_count`), and wrapping evidence inside untrusted `<evidence>` XML blocks.
  - **OpenRouter LLM Provider Abstraction, Grounding Audit & Analyst Workflows (`llm_client.py`, `prompts.py`, `service.py`, `tasks.py`, `router.py`):**
    - Provider abstraction defaulting to **OpenRouter** (`OPENROUTER_API_KEY`, `OPENROUTER_BASE_URL`, `LLM_MODEL` exclusively from env vars with `repr=False`, Redis per-user minute rate limiting, retries, timeouts, zero key leakage). Falls back deterministically to `extractive_fallback` when credentials are absent/unavailable and returns `insufficient_evidence` when no workspace chunks meet threshold.
    - Post-generation `verify_response_grounding` strips unknown citations and flags ungrounded CVE/ATT&CK mentions. Added persistent `analyst_sessions` & `analyst_messages`, SSE streaming (`/ask/stream`), Markdown investigation export (`/export`), RBAC (`INTEL_CORRELATE_READ`, `INTEL_CORRELATE_MANAGE`, `ANALYST_READ`, `ANALYST_ASK`), Celery tasks (`aegisgraph.run_intel_correlation`, `aegisgraph.reindex_knowledge`), and audit logging.
  - **Frontend Screens (`frontend/src/features/intelligence/`, `frontend/src/features/analyst/`):**
    - Built `/intelligence` (`ThreatIntelligencePage`: correlation overview, feed freshness warnings, filters, status triage, evidence provenance inspector, and "Investigate with AI" handoff) and `/analyst` (`AiAnalystPage`: persistent session sidebar, starter prompts, Markdown export, response mode & citation audit badges, clickable citations, and Retrieved Evidence inspector), preserving the hybrid visual system.
  - **Phase 8 Completion (`llm_client.py`, `prompts.py`, `service.py`, detail-page actions):**
    - Added explicit Gemini and Ollama provider adapters with mocked normalization/streaming coverage, while retaining OpenRouter and OpenAI-compatible support.
    - Replaced simulated SSE chunks with provider-level token streaming. SSE now emits citations, tokens, fallback, cancellation, and completion events; partial and completed answers remain persisted as workspace-scoped analyst messages.
    - Added claim-level grounding enforcement that removes unsupported factual sentences, audits fabricated citations/CVE/ATT&CK references, and preserves insufficient-evidence and extractive-fallback responses.
    - Added entity-aware "Explain with AI" handoffs for findings, vulnerabilities, attack paths, and ML detections.
    - Added synchronous and asynchronous knowledge-reindex initiation/completion/failure audit events with retry metadata.
- **Database Migration:** `0008_intel_correl_ai_analyst` (`intel_threat_contexts`, `correlation_sync_runs`, `threat_correlations`, `knowledge_embeddings` + HNSW index, `analyst_sessions`, `analyst_messages`), verified downgrade to `0007_ml_threat_detection` and upgrade to `head`.
- **Verification Results (2026-12-12):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Worker `pytest -v` (`RUN_INFRA_TESTS=1`): **60 passed, 0 failed in 59.53s** (Phase 8 sanitizer/grounding/OpenRouter/STIX unit tests, live Postgres+pgvector+`all-MiniLM-L6-v2` RAG/correlation/SSE/isolation/RBAC integration tests, plus full Phase 1–7 suites).
  - Alembic downgrade `0008_intel_correl_ai_analyst -> 0007_ml_threat_detection` and `upgrade head`: passed.
  - Frontend `npm run typecheck`, `npm run lint`, `npm test` (**23 passed across 11 test files**), and `npm run build`: all passed.
  - Root infra validation (`docker compose config --quiet`, `tests/infra/test_compose_foundation.py`): **2 passed**.
  - Live HTTP verification on seeded demo workspace: `current_phase=8`, `13` correlations (`2` verified, `11` inferred, `2` KEV attack-path links), `33` pgvector chunks indexed with `sentence-transformers/all-MiniLM-L6-v2`, live grounded `/analyst/sessions/{id}/ask` returning `extractive_fallback` with `8` retrieved citations and `grounding_passed=True`, and `http://localhost:5173/` HTTP `200`.

---

## Phase 9: Security Simulation, Investigations & Reporting (Completed — 2026-12-13)

- **Scope Delivered:**
  - **Security Posture Simulation Engine (`app/modules/simulations/`):**
    - Implemented non-destructive counterfactual simulation (`engine.py`) detaching live workspace `GraphNode`, `GraphEdge`, `VulnerabilityFinding`, `Asset`, `EntryPointClassification`, and `CrownJewelDesignation` rows into plain in-memory `_Sim*` dataclasses before deep-copying and running bounded path discovery + scoring deltas across `remediate_vulnerabilities`, `isolate_asset`, `restrict_network_connection`, `remove_permission_edge`, `apply_security_control`, `reduce_asset_exposure`, and `composite` scenarios (`paths_eliminated`, `paths_reduced_risk`, `newly_exposed_paths`, chokepoints resolved, assumptions, limitations) **without modifying production tables**.
    - Added Celery task `aegisgraph.run_security_simulation`, scenario re-runs, and `/api/v1/workspaces/{workspace_id}/simulations/*` endpoints enforced by `SIMULATION_READ` and `SIMULATION_RUN`.
  - **Investigation Case Management (`app/modules/investigations/`):**
    - Implemented workspace-scoped `investigations`, `investigation_links` (unique per `(investigation_id, entity_type, entity_id)` linking canonical assets, vulnerabilities, attack paths, detections, correlations, AI analyst sessions, simulations, and evidence without entity duplication and validating workspace ownership), and immutable `investigation_activities` timelines alongside `AuditLog` entries.
    - Added status lifecycle (`open`, `in_progress`, `contained`, `resolved`, `closed`), assignee membership validation, analyst notes, and grounded AI Analyst investigation summarization (`POST /investigations/{id}/ai-summary`) separating verified facts from simulated projections.
  - **Evidence Vault & Chain-of-Custody (`app/modules/evidence/`):**
    - Added validated file upload (`/evidence/upload`, enforcing `MAX_EVIDENCE_UPLOAD_BYTES`, rejecting blocked executable extensions & ELF/PE/Mach-O magic headers, sanitizing filenames, and guarding storage paths via `.resolve().is_relative_to(...)`), canonical reference evidence (`/evidence/reference`), `SHA-256` verification (`/evidence/{id}/verify`), and immutable `evidence_custody_events` (`collected`, `linked_to_investigation`, `integrity_verified`, `integrity_mismatch`, `downloaded`), explicitly noting no third-party legal forensic certification is claimed.
  - **Evidence-Backed Reporting Engine (`app/modules/reports/`):**
    - Built pure-Python ReportLab PDF (`reportlab>=4.2.0`), JSON, and Markdown generators (`generator.py`, `pdf_renderer.py`, Celery task `aegisgraph.generate_security_report`) pulling strictly from persisted DB records across all 7 templates (`workspace_posture`, `vulnerability_remediation`, `attack_path_exposure`, `threat_detection_analytics`, `threat_intel_correlation`, `investigation_report`, `simulation_comparison`), clearly separating verified facts, inferred signals, and simulated projections.
  - **Demo Bootstrap & Frontend Screens (`demo_seed.py`, `frontend/src/features/{simulations,investigations,evidence,reports}/`):**
    - Extended idempotent demo seeding (`INC-DEMO-01`, `isolate_asset` simulation eliminating `3/3` paths, `SHA-256` reference evidence, and PDF workspace posture report) and kept seeded lateral topology edges active across graph re-syncs.
    - Built `/simulations`, `/investigations`, `/investigations/:investigationId`, `/evidence`, and `/reports` inside the unified hybrid dark/light enterprise shell (no theme switcher), adding `apiDownloadBlob` for authenticated PDF/JSON/Markdown/evidence downloads.
  - **Phase 9 Completion Hardening:**
    - Investigation AI summaries now use the provider `generate()` contract with extractive fallback preserved.
    - Simulation, report, evidence, and canonical reference associations reject cross-workspace IDs; investigation/simulation report templates require explicit workspace-owned entities.
    - Report payload queries apply date boundaries consistently to vulnerabilities, detections, correlations, attack paths, investigations, and simulations.
    - Evidence uploads stream multipart chunks onto disk-backed `.tmp/*.part` staging files with mid-stream 413 cutoff, split-chunk binary header detection, incremental SHA-256 hashing, `request.app.state.settings` override honoring, and guaranteed cleanup on interruption/cancellation/association failure.
    - Simulation/report frontend components guard against same-frame double submissions (`useRef` + state) and poll persisted task states cleanly until terminal states or errors without timer leaks.
    - Celery simulation/report tasks separate permanent validation errors (`AppError`/`ValueError`, zero retries) from transient failures (bounded retries `max_retries=2`, `30s`/`60s` exponential backoff), preserve idempotency for completed records, and record failure audit metadata accurately.
    - Report payload queries normalize naive and offset-aware `period_start`/`period_end` bounds to UTC `[start, end]` (inclusive) consistently across vulnerabilities, attack paths (plus chokepoints/remediations), ML detections, threat correlations, investigations, and completed simulations.
- **Database Migration:** `0009_sim_investigations_reports` (`simulation_runs`, `investigations`, `investigation_links`, `investigation_activities`, `evidence_records`, `evidence_custody_events`, `generated_reports`), verified reversible `downgrade 0008_intel_correl_ai_analyst -> upgrade head` plus full `0001 -> 0009` upgrade on an isolated disposable PostgreSQL database.
- **Verification Results (2026-12-14):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Worker `pytest tests/test_phase9_unit.py -v`: **8 passed, 0 failed in 0.11s** (counterfactual simulation, executable/traversal blocking, PDF/MD rendering, Celery registration, disk-spooled streaming & cleanup, simulation/report retry + backoff + permanent failure + idempotency, UTC/offset schema normalization).
  - Isolated disposable PostgreSQL DB (`aegisgraph_p9_isolated` -> `alembic upgrade head` -> `RUN_INFRA_TESTS=1 pytest tests/test_phase9_integration.py -v` -> dropped): **3 passed, 0 failed in 4.00s** (Phase 9 E2E non-mutation/RBAC/isolation/all-7-reports PDF+JSON, mid-stream 413 & cleanup, inclusive UTC & `+05:30` report period boundaries across all supported sections).
  - Worker full backend `RUN_INFRA_TESTS=1 pytest -v`: **75 passed, 0 failed in 97.37s** (Phases 1–9 including real scanners and Alembic upgrade/downgrade cycle).
  - Frontend `npm run typecheck`, `npm run lint`, `npx vitest run src/tests/Phase9Polling.test.tsx` (**3 passed**), `npm test -- --run` (**35 passed across 15 test files**), and `npm run build`: all passed.
  - Infrastructure: `docker compose config --quiet` exited `0`; `backend` & `worker` rebuilt cleanly; `git diff --check` exited `0`.

## Phase 10 — Stage 10.1: Critical & High Security Hardening (Completed — 2026-12-15)

- **Scope Delivered:**
  - **Bounded Disk-Spooled Ingestion & Archive Bomb Guards (`app/modules/ingestion/{router,service,validators}.py`):**
    - Replaced whole-file `await file.read()` RAM buffering on `POST /workspaces/{workspace_id}/artifacts/upload` with `stream_ingestion_to_temp(...)` writing chunks to workspace-isolated `.tmp/ingestion_*.part` staging files while calculating `SHA-256` incrementally, blocking executable magic headers across chunk boundaries, enforcing `MAX_INGESTION_UPLOAD_BYTES` mid-stream (`413`), guaranteeing cleanup on client disconnection/cancellation/DB failure, and enforcing actual streaming uncompressed byte caps inside `_validate_zip_stream`, `_validate_tar_stream`, and `safe_extract_archive`.
  - **SSRF, DNS-Rebinding & Redirect Hardening (`app/modules/ingestion/{validators,scanners}.py`):**
    - Enforced non-empty `ALLOWED_REPO_HOSTS` in `staging`/`production`, fail-closed DNS resolution errors (`repository_dns_resolution_failed`), IPv4-mapped IPv6 loopback/private checks, immediate pre-clone URL/DNS re-validation inside `clone_repository_safe`, disabled HTTP redirects (`-c http.followRedirects=false`), and HTTPS-only protocol allowlisting (`-c protocol.allow=never`, `-c protocol.https.allow=always`, `-c protocol.file.allow=never`, `-c submodule.recurse=false`).
  - **Cross-Workspace Intelligence Isolation (`app/modules/vuln_intel/service.py`, `app/modules/workspaces/service.py`):**
    - Removed `IntelSyncRun.workspace_id.is_(None)` query fallback from `get_vulnerability_summary` and `list_intel_sync_runs`, and purged tenant `IntelSyncRun` rows explicitly during permanent workspace deletion so `ON DELETE SET NULL` never orphans tenant sync logs across workspaces.
  - **Production Configuration, Headers, Rate Limiting & Credential Hygiene (`app/core/{config,rate_limit}.py`, `app/main.py`, `app/modules/{auth,system,ai_analyst,investigations,ml_detection,simulations}/`):**
    - Strengthened `Settings.validate_production_secrets` (non-default DB password, `cookie_secure=True`, `access_token_expire_minutes <= 60`, non-wildcard HTTPS/non-localhost `CORS_ORIGINS`, non-empty `ALLOWED_REPO_HOSTS`, explicit `TRUSTED_HOSTS`), disabled `/docs`, `/redoc`, and `/api/v1/openapi.json` by default in `staging`/`production` via `API_DOCS_ENABLED`, added `_HealthExemptTrustedHostMiddleware` + global security response headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Strict-Transport-Security`), masked production health errors, verified trusted proxies before reading `X-Forwarded-For`, added Redis fixed-window rate limiting across `/auth/*`, uploads/scans, ML train/detect, simulations, and investigation AI summaries, moved `GeminiProvider` key transmission from URL query params to `x-goog-api-key` headers, fixed `uuid.UUID` cast in `/auth/logout`, and redacted broker exception types in scan/graph dispatch failures.
- **Verification Results (2026-12-15):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Isolated disposable PostgreSQL DB (`aegisgraph_p10_1` -> `alembic upgrade head` -> `RUN_INFRA_TESTS=1 pytest -v` -> dropped): **81 passed, 0 failed in 61.47s** (including new tests for production config validation, prod headers/docs/health error redaction, trusted proxy IP & 429 rate limiter, SSRF/redirect/DNS failure/re-validation, disk-spooled ingestion & archive bomb caps, Gemini `x-goog-api-key` header, streamed `413` HTTP upload cleanup, and workspace-deletion `IntelSyncRun` isolation).
  - **Stage 10.1 Focused Security Review & Fixes (2026-12-15):** Verified all 5 review targets (`scanners._PinnedConnectProxy` raw socket IP pinning eliminating `getaddrinfo` DNS-rebinding TOCTOU + standard HTTPS port 443 enforcement; `rate_limit.py` fail-closed HTTP `503` in `staging`/`production` + pre-flight rate limit on SSE `/ask/stream`; explicit `require_permissions(INVESTIGATION_MANAGE, ANALYST_ASK)` on investigation AI summaries independent of rate limiting; right-to-left `X-Forwarded-For` proxy walking in `get_client_ip` + explicit CORS `allow_headers`; and strengthened JWT secret entropy check + production `404` test on `/auth/dev-auto-login`). Re-verified on isolated PostgreSQL DB `aegisgraph_p10_1_sec`: `ruff check app tests` (`0` errors), **`83 passed, 0 failed in 65.30s`**, frontend `typecheck`/`lint`/Vitest (`35/35` across `15` files), and `docker compose config --quiet`.
  - Frontend regression checks: `npm run typecheck`, `npm run lint`, `npm test -- --run` (**35 passed across 15 files**), and `npm run build` passed.
  - Infrastructure: `docker compose config --quiet` exited `0`; `backend` & `worker` rebuilt cleanly; `git diff --check` exited `0`.

---

## Phase 10 — Stage 10.2: Backend Reliability, Async Safety & Performance Optimization (Completed — 2026-12-16)

- **Scope Delivered:**
  - **Database Pooling, Statement Timeouts & Session Lifecycle (`app/core/{config,database}.py`):**
    - Configured explicit SQLAlchemy pool tuning (`db_pool_size=10`, `db_max_overflow=10`, `db_pool_recycle_seconds=1800`, `db_pool_timeout_seconds=15`) and PostgreSQL `connect_timeout=2` + `statement_timeout` (`db_statement_timeout_ms=30000` API / `worker_db_statement_timeout_ms=120000` worker).
    - Hardened `get_db()` to execute `db.rollback()` on any exception (`BaseException`) before closing, and introduced `celery_db_session()` with `NullPool`, guaranteed `db.close()`, and `engine.dispose()`.
  - **Celery Worker Hardening, Task Engine Cleanup & Broker Dispatch (`app/core/celery_app.py`, Phase 3–8 `tasks.py`, Phase 6–8 `service.py`):**
    - Eliminated per-task SQLAlchemy engine leaks across `attack_paths/tasks.py`, `ml_detection/tasks.py`, and `ai_analyst/tasks.py`, and unified Phase 3–8 background tasks (`ingestion`, `vuln_intel`, `graph`, `attack_paths`, `ml_detection`, `ai_analyst`) on `celery_db_session()`, `max_retries=2`, bounded exponential backoff, non-retriable permanent failure separation (`AppError`/`ValueError`), terminal `failed` status persistence with audit events, and idempotency guards.
    - Added `raise_on_error: bool = False` propagation (`raise_on_error=True` in Celery tasks) across `execute_attack_path_analysis`, `execute_training_run`, `execute_workspace_correlation`, `sync_workspace_graph`, and `execute_scan_job_sync`, plus idempotent skipping of `insufficient_data` ML runs, `partial` correlation runs, already-succeeded `ScannerExecution`s, and already-inserted SBOM `AssetPackage`s on multi-scanner retry.
    - Hardened `celery_app.py` with `broker_connection_retry_on_startup=True`, bounded broker/result transport timeouts, `task_reject_on_worker_lost=True`, `worker_max_tasks_per_child=100`, `worker_cancel_long_running_tasks_on_connection_loss=True`, and guarded `on_worker_ready` model pre-warming.
    - Added explicit broker dispatch `503` handling + failure persistence & audit logging across `attack_paths`, `ml_detection`, and `ai_analyst` async `.delay()` callers.
  - **Async Event-Loop Safety (`app/modules/{ingestion,evidence,ml_detection,investigations,ai_analyst}/`):**
    - Offloaded synchronous rate checks, SQLAlchemy DB transactions, CSV parsing (`parse_and_ingest_telemetry_csv_bytes`), disk upload finalization, and CPU `SentenceTransformer.encode()` RAG retrieval/reindexing from `async def` FastAPI routes and services onto AnyIO worker threads via `run_in_threadpool(...)` while keeping async HTTP `await provider.generate(...)` / `stream_generate(...)` non-blocking; ensured `UploadFile` cleanup in `upload_artifact` and `ingest_telemetry_csv`, and fixed uninitialized `accumulated_was_streamed` in `stream_analyst_question`.
  - **Query Optimization, Pagination, Streaming Downloads & Liveness Probes (`app/core/streaming.py`, `app/main.py`, `workspaces/`, `attack_paths/`, `vuln_intel/`, `ingestion/`, `reports/`, `evidence/`):**
    - Replaced `2N` workspace listing count queries with batch `GROUP BY` counts (`workspaces/service.py`); replaced `attack_paths` in-memory slice pagination with SQL `count`/`offset`/`limit` + `id ASC` tiebreaker; switched `get_vulnerability_summary` to 6-column scalar projection and pre-populated `asset_cache` in `sync_workspace_findings_to_canonical`; added bounded `limit`/`offset` pagination + `id ASC` tiebreaker to `list_artifacts`; fixed `reports/generator.py` scanner provenance (`primary_scanner`) and template-selective DB queries.
    - Implemented 64 KiB chunked streaming (`iter_file_chunks`) with deterministic descriptor closure and `Content-Length` + `X-Content-Type-Options: nosniff` headers for `/evidence/{id}/download` and `/reports/{id}/download`.
    - Added dependency-free `GET /health/live` liveness probe and `GET /health/ready` readiness alias exempted in `_HealthExemptTrustedHostMiddleware`.
- **Database Migration:** Not required (`alembic check` confirmed existing workspace-leading composite indexes cover hot queries; `0009_sim_investigations_reports (head)` verified).
- **Verification Results (2026-12-16):**
  - Backend `ruff check app tests`: passed (`0` errors).
  - Isolated disposable PostgreSQL DB (`aegisgraph_p10_2_rev` -> `alembic upgrade head` -> `RUN_INFRA_TESTS=1 pytest -v` -> dropped): **103 passed, 0 failed in 68.31s** (including 20 Stage 10.2 regression tests in `tests/test_phase10_2_reliability.py`).
  - Frontend `npm run typecheck`, `npm run lint`, and `npx vitest run` (**35 passed across 15 files**): all passed (zero frontend files modified in Stage 10.2).
  - Infrastructure: `docker compose config --quiet` exited `0`; `backend` & `worker` rebuilt cleanly; `git diff --check` exited `0`.
