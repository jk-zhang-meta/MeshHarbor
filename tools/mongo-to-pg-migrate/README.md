# MeshHarbor MongoDB -> PostgreSQL 17 Offline ETL & Verification Tool

Zero-dependency (pure Python 3.10+ stdlib + `psql`) offline ETL and hard cutover SHA-256 verification tool for migrating a `mongodump` directory into MeshHarbor's PostgreSQL 17 schema (`crates/db/migrations/0001_initial.sql`).

## Highlights

- **Zero pip dependencies**: Pure-Python typed BSON decoder/encoder + transactional `psql -v ON_ERROR_STOP=1` streaming `COPY` loader — runs identically on development hosts and minimal Linux servers (`isvoro-hk`).
- **Complete 94-table coverage**: Dynamically parses all 92 tables from `crates/db/migrations/0001_initial.sql` plus the 2 fleet auxiliary metadata tables (`device_invite_feature_meta`, `device_service_epochs`), and explicitly tracks the 24 retired legacy Mongo collections (`growth_*`, retired chat/conference/billing/newsletter collections).
- **Zero re-enrollment invariant**: Preserves exact 24-hex `ObjectId` strings in `id` and every `*_id` column, `agents.agent_token_hash`, `agents.name_sync*`, `overlay_nodes` (`node_ref_kind`/`node_ref_id`, `wg_public_key`, `overlay_ip`, access-receipt fields, `supports_relay_denied`, derived `overlay_node_retired_keys`), `device_share_grants`, `device_invites`, `vpn_*`, `rc_resume_scope` (`(kind='all', target_id=NULL)`), and soft-deleted tombstones (`deleted_at`).
- **Preserves `security_rev` nullability**: Keeps missing `security_rev` as `NULL` on `users`, `tenants`, and `tenant_members` (`0001_initial.sql` invariant #3 so `SECURITY_REV_BUMP_EXPR` initializes `NULL -> 1` rather than freezing on `<= 0`). Computes `users.email_identity = lower(btrim(email))`.
- **Configurable telemetry pruning**: Prunes expired high-volume telemetry (`agent_logs` > 3d, raw `stats_*` > 7d, `peer_relay_audit` > 14d) using a fast pre-decode BSON top-level scan while **never** pruning any control-plane, identity, device, overlay, share, invite, VPN, or tombstone row.
- **Hard cutover verification gate (`--verify`)**: Checks **0 PK-set diff** on every control-plane table and **exact canonical SHA-256 field-tuple checksums** across critical security/identity/enrollment/overlay/VPN columns. Exits non-zero on any mismatch.

## Usage

```bash
# 1. Dry-run validation (decode, transform, and validate every row without touching PG)
python3 tools/mongo-to-pg-migrate/migrate.py \
  --dump-dir /opt/meshharbor/pg-migration/dump/meshharbor_test \
  --dry-run

# 2. Full schema apply + atomic load + hard SHA-256 cutover verification
python3 tools/mongo-to-pg-migrate/migrate.py \
  --dump-dir /opt/meshharbor/pg-migration/dump/meshharbor_test \
  --pg-url "postgresql://meshharbor:<pw>@127.0.0.1:5432/meshharbor" \
  --apply-schema \
  --truncate-first \
  --migrate-and-verify \
  --json-report /tmp/pg-cutover-report.json

# 3. Standalone verification gate (exit 0 = PASS, exit 1 = FAIL)
python3 tools/mongo-to-pg-migrate/migrate.py \
  --dump-dir /opt/meshharbor/pg-migration/dump/meshharbor_test \
  --pg-url "postgresql://meshharbor:<pw>@127.0.0.1:5432/meshharbor" \
  --verify

# 4. Customize telemetry retention cutoffs (or disable pruning with --no-prune)
python3 tools/mongo-to-pg-migrate/migrate.py \
  --dump-dir /path/to/dump \
  --pg-url "postgresql://..." \
  --logs-days 3 --stats-days 7 --audit-days 14
```

## Self-Test (Local PostgreSQL 17.12)

```bash
python3 tools/mongo-to-pg-migrate/test_migrate.py
```

Spins up an ephemeral PostgreSQL 17.12 cluster, writes synthetic typed `.bson` fixtures covering all BSON wire types and edge cases, tests `--dry-run`, `--apply-schema --migrate-and-verify`, idempotent `ON CONFLICT` re-runs, `--truncate-first`, `BYTEA` `\x...` encoding, retention pruning, and negative tamper detection in `--verify`, then cleans up the temporary cluster automatically.
