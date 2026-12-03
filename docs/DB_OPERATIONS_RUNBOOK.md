# Database Operations & Reliability Runbook (DBRE)

## 1. Recovery Objectives (RPO & RTO)
- **Current Single-Node SQLite (WAL mode):**
  - **RPO Target:** `<= 15 minutes` (scheduled hot online backup via `sqlite3.Connection.backup`).
  - **RTO Target:** `<= 5 minutes` (measured by automated restore verification drill).
- **Production PostgreSQL HA Path:**
  - Continuous WAL archiving (`RPO <= 1 min`), 1 synchronous replica + 1 async read replica + automated failover via Patroni (`RTO <= 30 min`).

---

## 2. Automated Backup & Tested Restore Drill

> *"An untested backup is not a backup."*

Use `backend/app/db/backup.py` (`backup_and_verify_restore(db_path, backup_dir)`) to:
1. Take a consistent **hot online backup** while SQLite is serving concurrent WAL reads/writes.
2. Restore the backup into a throwaway verification database.
3. Run `PRAGMA integrity_check;` (`ok`) and verify `restored_rows == source_rows`.
4. Measure and report actual **RTO (`rto_ms`)**.

---

## 3. Query Optimization & Indexing Guards
- **Composite Indexes on `scan_history`:**
  - `ix_scan_verdict_created (verdict, created_at)`
  - `ix_scan_type_created (analysis_type, created_at)`
- **Aggregation Pushdown (`/api/v1/stats`):** Uses SQL `COUNT()`, `AVG()`, `SUM(CASE ...)`, and `GROUP BY` instead of loading rows into application memory.
- **Projected Reads (`/api/v1/history`):** Queries only the 8 display columns instead of `SELECT *`.

---

## 4. Zero-Downtime Schema Migrations (Expand-Contract)
1. **Expand:** Add nullable columns or new indexes (`CREATE INDEX CONCURRENTLY` in PostgreSQL) with bounded `lock_timeout = '1s'`.
2. **Backfill:** Update historical rows in bounded primary-key batches (`WHERE id BETWEEN :lo AND :hi`).
3. **Contract:** Drop deprecated columns only after all application writers have rolled forward.
