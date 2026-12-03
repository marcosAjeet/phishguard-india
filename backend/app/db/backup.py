"""
Database Backup & Automated Restore Verification (DBRE)
"An untested backup is not a backup." — Uses SQLite's online backup API,
restores into a throwaway verification DB, runs PRAGMA integrity_check,
verifies row counts, and measures actual RTO.
"""
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict


def backup_and_verify_restore(db_path: Path, backup_dir: Path) -> Dict:
    """Perform an online SQLite backup and verify restore integrity + RTO."""
    if not db_path.exists():
        raise FileNotFoundError(f"Source database not found: {db_path}")

    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_file = backup_dir / f"phishguard_backup_{stamp}.db"
    verify_file = backup_dir / f"phishguard_verify_restore_{stamp}.db"

    # 1. Online hot backup (safe while app handles concurrent reads/writes in WAL mode)
    src_conn = sqlite3.connect(str(db_path))
    bkp_conn = sqlite3.connect(str(backup_file))
    try:
        src_conn.backup(bkp_conn)
        src_count = src_conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    finally:
        bkp_conn.close()
        src_conn.close()

    # 2. Timed restore drill into throwaway verification DB
    t0 = time.perf_counter()
    bkp_read = sqlite3.connect(str(backup_file))
    rst_conn = sqlite3.connect(str(verify_file))
    try:
        bkp_read.backup(rst_conn)
        integrity = rst_conn.execute("PRAGMA integrity_check;").fetchone()[0]
        restored_count = rst_conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    finally:
        rst_conn.close()
        bkp_read.close()
        if verify_file.exists():
            verify_file.unlink()

    rto_ms = round((time.perf_counter() - t0) * 1000, 2)
    passed = integrity == "ok" and restored_count == src_count

    return {
        "backup_file": str(backup_file),
        "integrity_check": integrity,
        "source_rows": src_count,
        "restored_rows": restored_count,
        "rto_ms": rto_ms,
        "verified": passed,
    }
