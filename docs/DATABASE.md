# Database & Migrations

## Engine & Extensions

- **PostgreSQL 16** using image `pgvector/pgvector:pg16`
- **SQLAlchemy 2.x** with **`psycopg` v3** driver (`postgresql+psycopg://`)
- **`pgvector` extension** initialized via both `infrastructure/postgres/init/01-pgvector.sql` and Alembic revision `0001_initial_foundation`.

## Schema Scope

- **Phase 1 (`0001_initial_foundation`):** `pgvector` extension + `system_metadata` table.
- **Phase 2 (`0002_auth_workspaces_assets`):**
  - `users` (`id`, `email`, `full_name`, `password_hash`, `is_active`, `default_workspace_id`)
  - `refresh_tokens` (`id`, `user_id`, `token_hash` SHA-256, `expires_at`, `revoked_at`)
  - `workspaces` (`id`, `name`, `slug`, `description`, `is_archived`, `archived_at`, `created_by`)
  - `workspace_memberships` (`id`, `workspace_id`, `user_id`, `role` in `owner|admin|analyst|viewer`)
  - `assets` (`id`, `workspace_id`, `name`, `asset_type`, `hostname`, `ip_address`, `operating_system`, `environment`, `criticality`, `business_owner`, `tags` JSONB, `is_archived`, plus partial unique indexes preventing duplicate active names/hostnames per workspace)
  - `audit_logs` (`id`, `workspace_id`, `actor_user_id`, `actor_email`, `action`, `resource_type`, `resource_id`, `outcome`, `metadata_json` JSONB, `request_id`, `ip_address`)
- **Phase 3 (`0003_security_ingestion_scans`):**
  - `ingestion_artifacts` (`id`, `workspace_id`, `asset_id`, `uploaded_by`, `source_type`, `original_filename`, `content_type`, `size_bytes`, `sha256`, `storage_path`, `repository_url`, `git_ref`, `sbom_format`, `validation_status`, `metadata_json` JSONB)
  - `scan_jobs` (`id`, `workspace_id`, `asset_id`, `artifact_id`, `created_by`, `celery_task_id`, `scanners_requested` JSONB, `status`, `error_message`, `total_findings`, `started_at`, `completed_at`, `duration_ms`)
  - `scanner_executions` (`id`, `scan_job_id`, `workspace_id`, `scanner_name`, `scanner_version`, `status`, `exit_code`, `command_summary`, `stdout_excerpt`, `stderr_excerpt`, `findings_count`, `duration_ms`, `error_message`)
  - `asset_packages` (`id`, `workspace_id`, `asset_id`, `scan_job_id`, `artifact_id`, `name`, `version`, `ecosystem`, `purl`, `license`, `source_format`)
  - `security_findings` (`id`, `workspace_id`, `asset_id`, `scan_job_id`, `scanner_execution_id`, `source_scanner`, `rule_id`, `title`, `description`, `severity`, `status`, `file_path`, `line_start`, `line_end`, `package_name`, `package_version`, `fixed_version`, `cve_ids` JSONB, `cwe_ids` JSONB, `evidence_json` JSONB, `remediation`, `raw_source_ref` JSONB, `fingerprint`, `detected_at`)
- **Phase 4 (`0004_vuln_threat_intel`):**
  - Global threat catalogs: `cve_catalog` (NVD metadata & cache status), `kev_entries` (CISA KEV catalog), `epss_scores` & historical `epss_observations` (unique `(cve_id, score_date)`), `mitre_techniques`, and `intel_sync_runs` (provider status telemetry).
  - Workspace-scoped canonical intelligence: `vulnerability_findings` (unique `(workspace_id, fingerprint)`, raw intel columns separate from derived `priority_score`/`priority_level`/`priority_explanation` and triage workflow), `vulnerability_observations` (unique `security_finding_id`, preserving multi-scanner evidence), `vulnerability_attack_techniques` (rationale-backed ATT&CK links), and immutable `vulnerability_triage_events`.
- **Phase 5 (`0005_graph_infrastructure`):**
  - Workspace-scoped persistent knowledge graph tables: `graph_nodes` (`id`, `workspace_id`, `entity_type`, unique `(workspace_id, node_key)`, `display_name`, `source_entity_type`, `source_entity_id`, `attributes_json`, `provenance_json`, `is_active`, `first_seen_at`, `last_seen_at`), `graph_edges` (`id`, `workspace_id`, `source_node_id`, `target_node_id`, `relationship_type`, `classification` `observed|inferred`, `confidence`, `evidence_ref`, `provenance_source`, `metadata_json`, `is_active`, unique `(workspace_id, source_node_id, target_node_id, relationship_type)`), and `graph_sync_runs` (sync execution status, Celery task ID, mode, counts, error messages).
- **Phase 6A (`0006_attack_paths_risk_engine`):**
  - Workspace-scoped attack-path intelligence tables: `entry_point_classifications` (unique `(workspace_id, node_key)`), `crown_jewel_designations` (unique `(workspace_id, node_key)`), `attack_path_analysis_runs` (methodology version, hop/inference bounds, aggregate counts), `attack_paths` (unique `(analysis_run_id, path_signature)`, derived risk score/level, confidence, evidence coverage, JSONB breakdown/explanation/uncertainty), `attack_path_steps` (ordered transitions with `observed_status`, preconditions, limitations, CVE/MITRE refs), `attack_path_chokepoints`, and `attack_path_remediations` (`evidence_supported|best_practice`, advisory non-destructive note).
- **Phase 7 (`0007_ml_threat_detection`):**
  - Workspace-scoped telemetry, ML/DL registry, and detections: `security_events` (unique `(workspace_id, event_fingerprint)`, `is_synthetic` and optional binary `label`, JSONB sanitized payload & provenance), `ml_training_runs` (chronological split counts, dataset summary, status including `insufficient_data`, Celery task ID), `ml_model_versions` (`model_family`, `framework`, `scoring_kind`, held-out `metrics_json`, internal `artifact_filename` omitted from API DTOs), `threat_detections` (unique `(workspace_id, fingerprint)`, optional verified `asset_id` / `vulnerability_id` / `attack_path_id` links, `anomaly_score`, `calibrated_probability`, derived `aegis_risk_score`, `feature_attributions_json`, triage state), and immutable `detection_triage_events`.
- **Phase 8 (`0008_intel_correl_ai_analyst`):**
  - Global ATT&CK STIX reference catalog: `intel_threat_contexts` (unique `(technique_id, stix_object_type, external_id)` for `intrusion_set` / `campaign` context).
  - Workspace-scoped correlation & RAG tables: `correlation_sync_runs` (feed freshness, provider statuses, stale warnings), `threat_correlations` (unique `(workspace_id, correlation_fingerprint)`, `evidence_classification` `verified_intelligence|inferred_association|contextual_intelligence`, confidence, lifecycle status, linked asset/vuln/detection/attack-path), `knowledge_embeddings` (`Vector(384)` for `all-MiniLM-L6-v2` with HNSW cosine index `ix_knowledge_embeddings_vec`, unique `(workspace_id, doc_fingerprint)`, `citation_id`, `is_verified_fact`), `analyst_sessions`, and `analyst_messages` (`response_mode`, citations, grounding summary, recommendations, token usage).
- **Phase 9 (`0009_sim_investigations_reports`):**
  - Non-destructive simulation & reporting tables: `simulation_runs` (`scenario_type`, `proposed_changes_json`, `status`, `baseline_snapshot_json`, `simulated_result_json`, `delta_summary_json`, `assumptions_json`, `limitations_json`, `duration_ms`), `generated_reports` (`report_type`, `report_format`, `scope_summary`, `period_start`, `period_end`, `status`, `content_json`, `file_rel_path`, `sha256_hash`, `methodology_note`, `limitations_json`).
  - Investigation & evidence tables: `investigations` (`status` `open|in_progress|contained|resolved|closed`, `severity`, `priority`, `owner_user_id`, `assigned_to_user_id`, `conclusion`, `remediation_decision`), `investigation_links` (unique `(investigation_id, entity_type, entity_id)` preserving provenance without duplicating source records), `investigation_activities` (immutable timeline & AI summaries), `evidence_records` (`evidence_type`, `classification`, `source_ref_type`, `source_ref_id`, `sha256_hash`, `storage_rel_path`, `integrity_status`), and `evidence_custody_events` (immutable chain-of-custody & access history).

All Phases 1–9 schema migrations are applied; Phase 10 focuses on integration testing, hardening, and production readiness.

## Persistent Volumes

Docker Compose persists data across container restarts using named volumes:
- `aegisgraph_postgres_data` -> `/var/lib/postgresql/data`
- `aegisgraph_redis_data` -> `/data`
- `aegisgraph_ingestion_data` -> `/var/lib/aegisgraph/ingestion` (shared between `backend` and `worker`)
- `aegisgraph_trivy_cache` -> `/root/.cache/trivy`

## Alembic Migration Commands

Run inside the backend container (or local backend directory with `DATABASE_URL` configured):

```bash
# Apply all migrations
docker compose exec backend alembic upgrade head

# Check current migration revision
docker compose exec backend alembic current

# Downgrade back to base (verified in Phase 1 tests)
docker compose exec backend alembic downgrade base

# Re-apply head
docker compose exec backend alembic upgrade head
```
