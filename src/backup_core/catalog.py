"""SQLite catalog for hosts, unified LOCAL/CLOUD backups, maintenance runs, and audit logs."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CatalogDB:
    """Thread-safe SQLite WAL catalog."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS hosts (
                    host_id TEXT PRIMARY KEY,
                    address TEXT NOT NULL,
                    ssh_port INTEGER NOT NULL DEFAULT 22,
                    group_id TEXT NOT NULL DEFAULT 'default',
                    shard_id TEXT NOT NULL DEFAULT 'shard-01',
                    status TEXT NOT NULL,
                    hostname TEXT,
                    os_info TEXT,
                    rsync_version TEXT,
                    db_clients TEXT,
                    allowed_roots TEXT NOT NULL,
                    host_key_fingerprint TEXT,
                    config_enc_path TEXT NOT NULL,
                    verified_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS backups (
                    backup_id TEXT PRIMARY KEY,
                    host_id TEXT NOT NULL REFERENCES hosts(host_id),
                    shard_id TEXT NOT NULL,
                    local_snapshot_id TEXT,
                    local_snapshot_path TEXT,
                    kopia_snapshot_id TEXT,
                    status TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    error_message TEXT
                );

                CREATE TABLE IF NOT EXISTS maintenance_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    shard_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    output TEXT,
                    ran_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor_upn TEXT NOT NULL,
                    actor_oid TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_id TEXT,
                    result TEXT NOT NULL,
                    detail TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )

    def upsert_host_pending(
        self,
        *,
        host_id: str,
        address: str,
        ssh_port: int,
        group_id: str,
        shard_id: str,
        allowed_roots: list[str],
        config_enc_path: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hosts (
                    host_id, address, ssh_port, group_id, shard_id, status,
                    allowed_roots, config_enc_path, created_at
                ) VALUES (?, ?, ?, ?, ?, 'PENDING_ONBOARD', ?, ?, ?)
                ON CONFLICT(host_id) DO UPDATE SET
                    address=excluded.address,
                    ssh_port=excluded.ssh_port,
                    group_id=excluded.group_id,
                    shard_id=excluded.shard_id,
                    status='PENDING_ONBOARD',
                    allowed_roots=excluded.allowed_roots,
                    config_enc_path=excluded.config_enc_path
                """,
                (
                    host_id,
                    address,
                    ssh_port,
                    group_id,
                    shard_id,
                    json.dumps(allowed_roots),
                    config_enc_path,
                    utc_now_iso(),
                ),
            )

    def mark_host_active(
        self,
        *,
        host_id: str,
        hostname: str,
        os_info: str,
        rsync_version: str,
        db_clients: str,
        allowed_roots: list[str],
        host_key_fingerprint: str,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE hosts
                SET status = 'ACTIVE',
                    hostname = ?,
                    os_info = ?,
                    rsync_version = ?,
                    db_clients = ?,
                    allowed_roots = ?,
                    host_key_fingerprint = ?,
                    verified_at = ?
                WHERE host_id = ?
                """,
                (
                    hostname,
                    os_info,
                    rsync_version,
                    db_clients,
                    json.dumps(allowed_roots),
                    host_key_fingerprint,
                    utc_now_iso(),
                    host_id,
                ),
            )

    def get_host(self, host_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM hosts WHERE host_id = ?", (host_id,)).fetchone()
            return dict(row) if row else None

    def list_hosts(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM hosts WHERE status = ? ORDER BY host_id", (status,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM hosts ORDER BY host_id").fetchall()
            return [dict(r) for r in rows]

    def record_backup(
        self,
        *,
        backup_id: str,
        host_id: str,
        shard_id: str,
        local_snapshot_id: str | None,
        local_snapshot_path: str | None,
        kopia_snapshot_id: str | None,
        status: str,
        size_bytes: int,
        started_at: str,
        finished_at: str,
        error_message: str | None = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO backups (
                    backup_id, host_id, shard_id, local_snapshot_id, local_snapshot_path,
                    kopia_snapshot_id, status, size_bytes, started_at, finished_at, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    backup_id,
                    host_id,
                    shard_id,
                    local_snapshot_id,
                    local_snapshot_path,
                    kopia_snapshot_id,
                    status,
                    size_bytes,
                    started_at,
                    finished_at,
                    error_message,
                ),
            )

    def get_backup(self, backup_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM backups WHERE backup_id = ?", (backup_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_backups(self, host_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if host_id:
                rows = conn.execute(
                    "SELECT * FROM backups WHERE host_id = ? ORDER BY started_at DESC",
                    (host_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM backups ORDER BY started_at DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    def list_local_backups_for_host(self, host_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM backups
                WHERE host_id = ? AND status = 'LOCAL_AND_CLOUD' AND local_snapshot_id IS NOT NULL
                ORDER BY started_at DESC
                """,
                (host_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def mark_backup_cloud_only(self, backup_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE backups
                SET status = 'CLOUD_ONLY',
                    local_snapshot_id = NULL,
                    local_snapshot_path = NULL
                WHERE backup_id = ?
                """,
                (backup_id,),
            )

    def record_maintenance(self, shard_id: str, status: str, output: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO maintenance_runs (shard_id, status, output, ran_at) VALUES (?, ?, ?, ?)",
                (shard_id, status, output, utc_now_iso()),
            )

    def list_maintenance(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM maintenance_runs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def record_audit(
        self,
        *,
        actor_upn: str,
        actor_oid: str,
        role: str,
        action: str,
        target_id: str | None,
        result: str,
        detail: str | None = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (
                    actor_upn, actor_oid, role, action, target_id, result, detail, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (actor_upn, actor_oid, role, action, target_id, result, detail, utc_now_iso()),
            )

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]
