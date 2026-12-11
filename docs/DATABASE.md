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

Future-phase domain tables (`scan_jobs`, `vulnerability_findings`, graph tables, ML tables, RAG embeddings, investigations) remain deferred to Phases 3–9.

## Persistent Volumes

Docker Compose persists data across container restarts using named volumes:
- `aegisgraph_postgres_data` -> `/var/lib/postgresql/data`
- `aegisgraph_redis_data` -> `/data`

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
