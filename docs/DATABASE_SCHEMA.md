# REAPay PostgreSQL & Storage Schema

REAPay models persistent project data in PostgreSQL (via SQLAlchemy + Alembic) and provides an embedded SQLite/memory repository in `reapay.storage.schema`:

- `users`: `id (UUID PK)`, `email (UNIQUE)`, `role`, `api_key_hash`, `created_at`
- `workspaces`: `id (UUID PK)`, `owner_id (FK -> users.id)`, `name`, `created_at`
- `projects`: `id (UUID PK)`, `workspace_id (FK)`, `name`, `description`, `created_at`
- `analysis_jobs`: `id (UUID PK)`, `project_id (FK)`, `module`, `status`, `started_at`, `completed_at`
- `binary_artifacts`: `id (UUID PK)`, `project_id (FK)`, `filename`, `sha256`, `format`, `architecture`, `object_uri`
- `ai_models`: `id (UUID PK)`, `project_id (FK)`, `name`, `format`, `architecture`, `parameter_count`, `quantization`
- `model_profiles`: `id (UUID PK)`, `model_id (FK)`, `latency_ms`, `tokens_per_sec`, `confidence_score`
- `api_endpoints`: `id (UUID PK)`, `project_id (FK)`, `method`, `path`, `auth_type`, `request_schema_json`, `response_schema_json`
- `protocol_schemas`: `id (UUID PK)`, `project_id (FK)`, `protocol_name`, `transport`, `schema_json`
- `analysis_findings`: `id (UUID PK)`, `job_id (FK)`, `severity`, `category`, `title`, `detail`
- `evidence_records`: `id (UUID PK)`, `finding_id (FK)`, `source_sha256`, `offset_hex`, `excerpt_redacted`
- `generated_sdks`: `id (UUID PK)`, `project_id (FK)`, `language`, `package_name`, `compiled_ok`, `output_uri`
- `documentation_artifacts`: `id (UUID PK)`, `project_id (FK)`, `format`, `content_uri`
- `test_results`: `id (UUID PK)`, `sdk_id (FK)`, `passed`, `total`, `report_json`
- `plugins`: `id (STR PK)`, `name`, `version`, `permissions_json`, `enabled`
- `audit_logs`: `id (UUID PK)`, `actor`, `action`, `target`, `outcome`, `created_at`
